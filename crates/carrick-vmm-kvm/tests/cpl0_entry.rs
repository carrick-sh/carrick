//! Executing KVM bindings for kernel.el1.task-load-entry,
//! kernel.syscall.captured-stack, kernel.vcpu.kick-el0-boundary and lifecycle
//! control-slot ownership. Linux set_robust_list(2): length 24 returns 0;
//! any other length returns EINVAL(22), preserving the previous head.
//! Budgets: one entry/completion per call, one publication per success,
//! zero semantic host forwards. Control observation/kicks are separate.
//! Missing KVM or an image is a failure; no Docker, retries or timing claims.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::needless_range_loop)]

use carrick_guest_arch::{AddressContext, ContextGeneration, FrameGpa, MmGeneration, RootGpa};
use carrick_mmu_core::x86::descriptor_txn::Access;
use carrick_sched_core::{ParkedContextWords, SlotId, ThreadIdentity, ZoneTables};
use carrick_vmm_kvm::cpl0_boot::Cpl0Carrier;
use carrick_x86_cpl0_host::cpl0_boot::Cpl0BootCarrier;
#[path = "common/kvm_pool_fixture.rs"]
mod kvm_pool_fixture;
use carrick_x86::cpl0_entry::{
    OBSERVE_ALLOCATOR, OBSERVE_DESCRIPTOR_PREPARE_PUBLISH, OBSERVE_DESCRIPTOR_PROTECT,
    OBSERVE_FORK_TABLE_WINDOW, OBSERVE_MMU_DRAIN, OBSERVE_MMU_ROOT, OBSERVE_NATIVE,
    OBSERVE_PORTAL_WINDOW, OBSERVE_RETIRE_REPOINT, OBSERVE_SHARED_COW_FAULT,
    OBSERVE_SHARED_LARGE_COW_FAULT, OBSERVE_SHARED_PREPARED_FAULT,
};
use carrick_x86::cpl0_scheduler::{
    ContextBinding, InterruptFrame, NativeContext, XsaveArea, admit_context, park_native_context,
    restore_native_context,
};
use kvm_pool_fixture::bounded_child::{in_bounded_child, is_bounded_child, run_bounded_child};
use kvm_pool_fixture::{
    physical_inventory, run_instrumented_pool_fixture, run_pool_fixture,
    try_run_instrumented_pool_fixture, witness_exec_retarget,
};
use std::num::NonZeroU64;
use std::path::PathBuf;
use std::time::Duration;

fn run_with_two_exposed_cpus(test: &str) -> bool {
    if std::env::var("CARRICK_TWO_CPU_FIXTURE_TEST").as_deref() == Ok(test) {
        return false;
    }
    let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
        .args(["--exact", test, "--nocapture"])
        .env("CARRICK_EXPOSED_CPUS", "2")
        .env("CARRICK_TWO_CPU_FIXTURE_TEST", test)
        .output()
        .expect("run two-CPU fixture in a fresh process");
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    true
}

fn user_access_program(index: u64) -> (Vec<u8>, Vec<i64>) {
    let mapped = 0x3_1000 + index * 0x1_0000;
    let code = 0x1_0000 + index * 0x1000;
    let unmapped_edge = mapped + 0xff8;
    let mut bytes = Vec::new();
    let calls = [
        (mapped, 2_u64, 0_i64),
        (mapped, 0, 0x51ab_cdef_1234_5678_i64),
        (mapped, 1, 0x51ab_cdef_1234_5678_i64),
        (mapped, 8, 0x51ab_cdef_1234_5678_i64), // typed chunk copy-in
        (mapped, 9, 0),                         // typed chunk copy-out
        (mapped, 0, 0x6ace_b00c_1234_5678_i64),
        (mapped, 10, 0), // wrong MM incarnation consumes no kernel bytes
        (mapped, 14, 0), // changed thread generation also refuses
        (mapped, 12, 0), // unsupported word width is typed InvalidWidth
        (mapped, 13, 0), // foreign task cannot validate this live CR3
        (mapped, 3, 0x1234_5678_i64),
        (mapped, 4, 16),
        (mapped, 5, 16),
        (code, 4, 16),
        (code, 5, 0),
        (0xffff_ffff_8000_0000, 4, 0), // mapped supervisor image is outside user range
        (0xffff_ffff_8000_0000, 0, -14),
        (0xffff_ffff_8000_0000, 1, -14),
        (0xffff_ffff_8000_0000, 2, -14),
        (0x0000_7fff_ffff_fffc, 0, -14), // eight-byte word crosses the ceiling
        (0x0000_7fff_ffff_fffc, 4, 0),   // validation rejects whole crossed range
        (u64::MAX - 3, 1, -14),          // wrapped copy cannot alias kernel
        (u64::MAX - 3, 8, -14),          // typed transfer refuses wrapped range
        (unmapped_edge, 4, 8),           // prefix ends at the unmapped next page
        (unmapped_edge, 5, 8),
        (unmapped_edge + 4, 1, -14), // preflight refuses a cross-page copy-in
        (unmapped_edge + 4, 2, -14), // preflight refuses a cross-page copy-out
        (0x7_0000, 0, -14),
        (0x7_0000, 11, 0), // mapped trait returns typed fault, not zero data
        (0x7_0000, 1, -14),
        (0x7_0000, 2, -14),
        (0x7_0000, 6, -14), // execute the #PF recovery path after bypassing preflight
        (0x7_0000, 7, -14),
        (0x7_0000, 4, 0),
        (0x7_0000, 5, 0),
    ];
    for (address, mode, _) in calls {
        bytes.extend_from_slice(&[0x48, 0xbf]); // mov rdi, user VA
        bytes.extend_from_slice(&address.to_le_bytes());
        bytes.extend_from_slice(&[0x48, 0xbe]); // mov rsi, operation
        bytes.extend_from_slice(&mode.to_le_bytes());
        bytes.extend_from_slice(&[0x48, 0xb8]);
        bytes.extend_from_slice(&0xffff_ffff_ffff_ff10_u64.to_le_bytes());
        bytes.extend_from_slice(&[0x0f, 0x05]); // syscall into shared kernel witness
        bytes.extend_from_slice(&[0x48, 0x89, 0xc7, 0x48, 0xb8]);
        bytes.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
        bytes.extend_from_slice(&[0x0f, 0x05]);
    }
    bytes.extend_from_slice(&[0x0f, 0x0b]);
    (
        bytes,
        calls.into_iter().map(|(_, _, expected)| expected).collect(),
    )
}

fn exercise_shared_kernel_user_access(smap: bool) {
    // Before the user-access leaf was bound, the first mapped call hit UD2.
    // Both live tasks use distinct stack pages and task-local fixup records.
    let (a, expected_a) = user_access_program(0);
    let (b, expected_b) = user_access_program(1);
    let mut carrier = Cpl0Carrier::boot(physical_inventory(), &image(), [&a, &b])
        .expect("real KVM + shared CPL0 image");
    if smap {
        carrier.enable_smap().expect("guest SMAP capability");
    }
    for (round, (expected_a, expected_b)) in expected_a.into_iter().zip(expected_b).enumerate() {
        for (task, expected) in [(0, expected_a), (1, expected_b)] {
            assert_eq!(
                carrier.observe(task).expect("bounded user access").result,
                expected,
                "task {task}, round {round}"
            );
        }
    }
}

#[test]
fn shared_kernel_user_access_recovers_from_bad_va() {
    exercise_shared_kernel_user_access(false);
}

#[test]
fn shared_kernel_user_access_restores_smap_ac() {
    exercise_shared_kernel_user_access(true);
}

#[test]
fn user_access_walks_the_second_live_root() {
    let mut program = vec![0x48, 0xbf]; // mov rdi, user data VA
    program.extend_from_slice(&carrick_x86::cpl0_scheduler::PROGRESS_DATA.to_le_bytes());
    program.extend_from_slice(&[0x48, 0xbe]); // mov rsi, read_u64 operation
    program.extend_from_slice(&0_u64.to_le_bytes());
    program.extend_from_slice(&[0x48, 0xb8]); // mov rax, user-access witness
    program.extend_from_slice(&0xffff_ffff_ffff_ff10_u64.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x48, 0x89, 0xc7, 0x48, 0xb8]);
    program.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let mut carrier =
        Cpl0Carrier::boot_lifecycle(physical_inventory(), &image(), [&program, &program])
            .expect("KVM image");
    assert_eq!(carrier.observe(1).expect("second-root user read").result, 0);
}

fn image() -> PathBuf {
    PathBuf::from(env!("CARRICK_X86_CPL0_FIXTURE_IMAGE"))
}

#[test]
fn production_cpl0_boot_retains_separate_supervisor_and_initial_extents() {
    let metadata_bytes = (carrick_core_abi::X86_CPL0_ZONE_OFFSET as usize
        + std::mem::size_of::<carrick_el1::memory::reservations::X86Cpl0Zone>()
        + 4095)
        & !4095;
    for initial_bytes in [0x20_000, 0x40_000, 0x80_000] {
        let carrier = Cpl0Carrier::boot_production(physical_inventory(), initial_bytes, None)
            .expect("production image on one KVM carrier VM");
        // Bootstrap RAM, dynamic metadata, allocator, the fork lifecycle
        // reserve (#3012), supervisor region, and the exact requested
        // initial MM extent each retain one slot.
        assert_eq!(carrier.physical_slot_count(), 6);
        assert_eq!(
            carrier.retained_bytes(),
            carrick_core_abi::X86_CPL0_METADATA_GPA as usize
                + metadata_bytes
                + carrick_el1_abi::EL1_BOOTSTRAP_METADATA_SIZE as usize
                + carrick_vmm_kvm::cpl0_boot::FORK_LIFECYCLE_RESERVE_LEN as usize
                + carrick_el1_abi::EL1_REGION_SIZE as usize
                + initial_bytes
        );
        assert!(
            carrier
                .fixture_user_leaf(carrick_vmm_kvm::cpl0_boot::USER_CODE)
                .is_err(),
            "production boot must leave user memory to the guest MM owner"
        );
    }
}

#[test]
fn production_kvm_boot_publishes_ring_scheduled_capability() {
    let expected_cpus = std::env::var("CARRICK_EXPOSED_CPUS")
        .ok()
        .map_or(2, |value| value.parse::<usize>().expect("CPU exposure"))
        .min(2);
    assert!(matches!(expected_cpus, 1 | 2));
    let carrier = Cpl0Carrier::boot_production(physical_inventory(), 0x20_000, None)
        .expect("production KVM boot");
    assert_eq!(
        carrier.initial_lifecycle_thread_executors(),
        carrick_el1_abi::ThreadExecutors::RingScheduled
    );
    let capabilities = carrier
        .carrier_capabilities()
        .expect("one carrier-wide record stamped before boot");
    let topology =
        carrick_hal::carrier::carrier_topology(&carrick_vmm_kvm::cpl0_boot::KvmX86Carrier);
    assert_eq!(capabilities.cpu_count(), topology.cpu_count());
    assert_eq!(capabilities.vcpu_budget(), topology.vcpu_budget());
    assert_eq!(
        capabilities.cpu_count().get().get() as usize,
        Cpl0BootCarrier::cpu_count(&carrier),
        "stamped CPUs must equal the production carrier's live vCPUs"
    );
    {
        use carrick_core_abi::carrier_capabilities::{
            CowSupply, ExecVenue, JobControl, PrivateFileVenue, ProcessFork, SignalDelivery,
            TimerDelivery,
        };
        assert_eq!(
            capabilities.executors(),
            carrick_el1_abi::ThreadExecutors::RingScheduled
        );
        assert_eq!(capabilities.cpu_count().get().get() as usize, expected_cpus);
        assert_eq!(
            capabilities.vcpu_budget().get().get() as usize,
            expected_cpus
        );
        assert_ne!(capabilities.counter_frequency().raw().get(), 0);
        assert_eq!(capabilities.process_fork(), ProcessFork::Native);
        assert_eq!(capabilities.exec_venue(), ExecVenue::NativeSuccessor);
        assert_eq!(capabilities.signal_delivery(), SignalDelivery::Full);
        assert_eq!(capabilities.timer_delivery(), TimerDelivery::Full);
        assert_eq!(capabilities.job_control(), JobControl::Served);
        assert_eq!(capabilities.cow_supply(), CowSupply::HostOnly);
        assert_eq!(
            capabilities.private_file_venue(),
            PrivateFileVenue::HostEager
        );
    }
}

#[test]
fn production_kvm_boot_reuses_allocated_topology() {
    if std::env::var("CARRICK_BOOT_TOPOLOGY_CHILD").as_deref() != Ok("1") {
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "production_kvm_boot_reuses_allocated_topology",
                "--nocapture",
            ])
            .env("CARRICK_BOOT_TOPOLOGY_CHILD", "1")
            .env("RUST_TEST_THREADS", "1")
            .env("CARRICK_EXPOSED_CPUS", "1")
            .output()
            .expect("one-seat topology child");
        assert!(
            output.status.success(),
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let topology =
        carrick_hal::carrier::carrier_topology(&carrick_vmm_kvm::cpl0_boot::KvmX86Carrier);
    assert_eq!(topology.cpu_count().get().get(), 1);
    // SAFETY: this exact-test child has one libtest worker, and measuring
    // topology has not started any host threads.
    unsafe { std::env::set_var("CARRICK_EXPOSED_CPUS", "2") };
    let carrier =
        Cpl0Carrier::boot_production_with_topology(physical_inventory(), 0x20_000, None, &topology)
            .expect("production KVM boot from captured topology");
    assert_eq!(
        carrier.carrier_capabilities().expect("stamp").cpu_count(),
        topology.cpu_count()
    );
    assert_eq!(carrier.vcpu_budget(), 1);
    assert_eq!(Cpl0BootCarrier::cpu_count(&carrier), 1);
}

#[test]
fn production_cpl0_boot_requires_smep_and_smap_on_both_cpus() {
    let carrier = Cpl0Carrier::boot_production(physical_inventory(), 0x20_000, None)
        .expect("production KVM boot");
    for slot in 0..2 {
        let cr4 = carrier.supervisor_cr4(slot).expect("stopped CPU state");
        assert_eq!(cr4 & ((1 << 20) | (1 << 21)), (1 << 20) | (1 << 21));
    }
}

#[test]
fn cpl0_supervisor_stub_is_rx_while_tables_and_idt_are_rw_nx() {
    let layout = carrick_x86::BringupLayout {
        trampoline_base: carrick_el1_abi::X86_CPL0_SUPERVISOR_IMAGE_GPA,
        gdt_base: 0x70_0000,
        pml4_base: 0x80_0000,
    };
    for carrier in [
        Cpl0Carrier::boot(physical_inventory(), &image(), [&[], &[]]).expect("fixture KVM boot"),
        Cpl0Carrier::boot_production(physical_inventory(), 0x20_000, None)
            .expect("production KVM boot"),
    ] {
        let idt = carrick_x86::fault_idt_base(layout);
        let stub = carrick_x86::fault_stub_base(layout);
        let tss = carrick_x86::fault_tss_base(layout);
        for data in [layout.pml4_base, idt, tss] {
            assert!(
                carrier
                    .bootstrap_supervisor_access(data, Access::Write)
                    .expect("data page")
            );
            assert!(
                !carrier
                    .bootstrap_supervisor_access(data, Access::Execute)
                    .expect("NX data")
            );
        }
        assert!(
            carrier
                .bootstrap_supervisor_access(stub, Access::Execute)
                .expect("stub code")
        );
        assert!(
            !carrier
                .bootstrap_supervisor_access(stub, Access::Write)
                .expect("RX stub")
        );
    }
}

#[test]
fn cpl0_forward_port_returns_host_result_through_shared_entry() {
    let mut program = vec![0x48, 0xc7, 0xc7, 0x03, 0x00, 0x00, 0x00]; // mov rdi, 3 (non-stdio fd)
    program.extend_from_slice(&[0x48, 0xb8]);
    program.extend_from_slice(&8u64.to_le_bytes()); // lseek, forwarded
    program.extend_from_slice(&[0x0f, 0x05, 0x48, 0x89, 0xc7, 0x48, 0xb8]);
    program.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let mut carrier =
        Cpl0Carrier::boot(physical_inventory(), &image(), [&program, &program]).expect("KVM image");
    let result = carrier
        .observe_with_forward(0, |frame| {
            assert_eq!(frame.rax, 8);
            frame.rax = 42;
            Ok(())
        })
        .expect("forwarded syscall returns to EL0");
    assert_eq!(result.result, 42);
    assert_eq!(result.semantic_host_exits, 1);
    assert_eq!(result.completions[0], 1);
}

fn file_region_program(number: u64, fd: u32) -> Vec<u8> {
    let mut program = vec![0xbf]; // mov edi,fd
    program.extend_from_slice(&fd.to_le_bytes());
    program.extend_from_slice(&[0x48, 0xb8]);
    program.extend_from_slice(&number.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x48, 0x89, 0xc7, 0x48, 0xb8]);
    program.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    program
}

#[test]
fn file_region_guest_stdio_parity_and_two_carrier_independence() {
    use carrick_el1_abi::{FileRegionError, HostObjectBinding, fd_map_lookup};
    use std::sync::atomic::Ordering;
    let program = file_region_program(32, 1); // dup(stdout)
    let mut a =
        Cpl0Carrier::boot(physical_inventory(), &image(), [&program, &program]).expect("carrier A");
    let mut b =
        Cpl0Carrier::boot(physical_inventory(), &image(), [&program, &program]).expect("carrier B");
    let a_binding = a.file_region_binding();
    let b_binding = b.file_region_binding();
    assert_ne!(a_binding.identity(), b_binding.identity());
    assert!(matches!(
        a.file_tables(b_binding),
        Err(FileRegionError::Foreign)
    ));
    assert_eq!(a.observe(0).expect("A dup stdout").result, 3);
    assert!(fd_map_lookup(b.file_tables(b_binding).expect("B tables").fd_map(), 5, 3).is_none());
    {
        let tables = a.file_tables(a_binding).expect("A tables");
        let (handle, _) = fd_map_lookup(tables.fd_map(), 5, 3).expect("region-resident dup");
        assert_eq!(
            tables.opens()[handle as usize - 1].host_object(),
            Some(HostObjectBinding::STDOUT)
        );
        tables.objects()[17].size.store(37, Ordering::Release);
    }
    assert_eq!(b.observe(0).expect("B dup stdout").result, 3);
    assert_eq!(
        b.file_tables(b_binding).expect("B tables").objects()[17]
            .size
            .load(Ordering::Acquire),
        0
    );
    drop(b);
    assert_eq!(
        a.file_tables(a_binding).expect("A survives B").objects()[17]
            .size
            .load(Ordering::Acquire),
        37
    );
}

#[test]
fn file_region_guest_closes_record_beyond_fifteen() {
    use carrick_core_abi::OpenRelease;
    use carrick_el1_abi::{DELEGATED_FLAG_READABLE, fd_map_lookup};
    use carrick_el1_linux::file_table::admit_host_fd;
    use std::os::fd::AsRawFd;
    use std::sync::atomic::Ordering;
    let program = file_region_program(3, 19); // close(fd 19)
    let mut carrier =
        Cpl0Carrier::boot(physical_inventory(), &image(), [&program, &program]).expect("carrier");
    let binding = carrier.file_region_binding();
    let host = std::fs::File::open("/dev/null").expect("real host object");
    {
        let tables = carrier.file_tables(binding).expect("retained tables");
        // The stopped carrier admitted the boot table's stdio (#2820).
        for fd in 0..3 {
            assert_eq!(
                fd_map_lookup(tables.fd_map(), 5, fd).map(|(handle, _)| handle),
                Some(fd as u32 + 1)
            );
        }
        for fd in 3..20 {
            assert_eq!(
                admit_host_fd(
                    tables.fd_map(),
                    tables.opens(),
                    tables.objects(),
                    5,
                    fd,
                    host.as_raw_fd(),
                    DELEGATED_FLAG_READABLE
                ),
                Some(fd as u32 + 1)
            );
        }
    }
    let result = carrier
        .observe(0)
        .expect("close authenticates region record 19");
    assert_eq!(result.result, 0);
    assert_eq!(result.semantic_host_exits, 0);
    let tables = carrier.file_tables(binding).expect("live tables");
    assert!(fd_map_lookup(tables.fd_map(), 5, 19).is_none());
    // F1a owns terminal release; regular files no longer cross inline.
    // Inspect the same handle/incarnation in the actual retained record.
    let open = &tables.opens()[19];
    assert_eq!(
        open.host_fd().expect("host binding").raw(),
        host.as_raw_fd()
    );
    assert_eq!(open.generation.load(Ordering::Acquire), 1);
    assert!(open.is_bound_to(&tables.objects()[19]));
    assert!(open.lifetime.is_terminal(1));
    assert_eq!(open.lifetime.release(1), OpenRelease::Stale);
    assert!(!open.lifetime.retain(1), "terminal cannot be resurrected");
}

#[test]
fn file_region_guest_refuses_foreign_publication() {
    let program = file_region_program(32, 1);
    let mut a =
        Cpl0Carrier::boot(physical_inventory(), &image(), [&program, &program]).expect("carrier A");
    let mut b =
        Cpl0Carrier::boot(physical_inventory(), &image(), [&program, &program]).expect("carrier B");
    assert_eq!(b.observe(0).expect("intact foreign-test control").result, 3);
    a.fixture_bind_file_region(0, b.file_region_binding())
        .expect("foreign binding witness");
    let error = a
        .observe(0)
        .expect_err("foreign publication must refuse guest table access");
    assert!(
        error
            .to_string()
            .starts_with("hypervisor operation failed: CPL0 fatal exit: payload 0xf202,"),
        "{error}"
    );
}

#[test]
fn file_region_guest_refuses_retired_publication() {
    let program = file_region_program(32, 1);
    let mut carrier =
        Cpl0Carrier::boot(physical_inventory(), &image(), [&program, &program]).expect("carrier");
    assert_eq!(
        carrier
            .observe(1)
            .expect("intact retired-test control")
            .result,
        3
    );
    carrier.fixture_retire_file_region();
    let error = carrier
        .observe(0)
        .expect_err("retired publication must refuse guest table access");
    assert!(
        error
            .to_string()
            .starts_with("hypervisor operation failed: CPL0 fatal exit: payload 0xf203,"),
        "{error}"
    );
}

#[test]
fn cpl0_rechecks_host_modified_return_frame_before_iret() {
    let mut program = vec![0x48, 0xc7, 0xc7, 0x03, 0x00, 0x00, 0x00]; // mov rdi, 3 (non-stdio fd)
    program.extend_from_slice(&[0x48, 0xb8]);
    program.extend_from_slice(&8_u64.to_le_bytes()); // forwarded lseek
    program.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let mut carrier =
        Cpl0Carrier::boot(physical_inventory(), &image(), [&program, &program]).expect("KVM image");
    let failure = carrier
        .observe_with_forward(0, |frame| {
            frame.rcx = 0x8000_0000_0000_0000; // noncanonical user RIP
            frame.rax = 42;
            Ok(())
        })
        .expect_err("invalid host-modified return must fail closed");
    assert!(
        format!("{failure:?}").contains("CPL0 fatal exit"),
        "invalid return requires a typed fatal exit: {failure:?}"
    );
}

fn production_probe_elf(code: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 0xb0 + code.len()];
    let file_size = bytes.len() as u64;
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4..7].copy_from_slice(&[2, 1, 1]);
    bytes[16..18].copy_from_slice(&2u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[24..32].copy_from_slice(&0x0040_00b0_u64.to_le_bytes());
    bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
    bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
    bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
    bytes[64..68].copy_from_slice(&1u32.to_le_bytes());
    bytes[68..72].copy_from_slice(&5u32.to_le_bytes());
    bytes[80..88].copy_from_slice(&0x400000u64.to_le_bytes());
    bytes[96..104].copy_from_slice(&file_size.to_le_bytes());
    bytes[104..112].copy_from_slice(&0x1000u64.to_le_bytes());
    bytes[112..120].copy_from_slice(&0x1000u64.to_le_bytes());
    bytes[0xb0..].copy_from_slice(code);
    bytes
}

fn append_mov(code: &mut Vec<u8>, register: &[u8], value: u64) {
    code.extend_from_slice(register);
    code.extend_from_slice(&value.to_le_bytes());
}

fn append_result_check(code: &mut Vec<u8>, failures: &mut Vec<usize>, expected: i8) {
    code.extend_from_slice(&[0x48, 0x83, 0xf8, expected as u8, 0x0f, 0x85]);
    failures.push(code.len());
    code.extend_from_slice(&0_i32.to_le_bytes());
}

/// #2142: a root `execve` rebinds the run root on the real KVM executor
/// that has it loaded. The production retarget moves the executor's loaded
/// binding, every executor's root binding and the physical CPU custody to
/// the successor; the real vCPU save then captures the successor's MM and
/// ASID generation. A predecessor that still owns its terminal role, and a
/// repeat retarget of the already-loaded successor, are both refused.
/// The witness preempts the loaded root once first, so its lease rolls to a
/// new generation (#3654). A lease generation the loaded root does not hold
/// (one past it, or the older one its preemption rolled past) is refused as
/// a lost predecessor and leaves the loaded and root custody in place.
#[test]
fn production_root_exec_retargets_the_loaded_kvm_executor() {
    // exit_group(0); the witness never enters the guest root.
    let code = [0xbf, 0, 0, 0, 0, 0xb8, 0xe7, 0, 0, 0, 0x0f, 0x05];
    let witness = witness_exec_retarget(&production_probe_elf(&code));
    assert!(
        witness
            .untransferred_refusal
            .as_deref()
            .is_some_and(|refusal| refusal.contains("transferred predecessor")),
        "{witness:?}"
    );
    assert!(
        witness
            .newer_generation_refusal
            .as_deref()
            .is_some_and(|refusal| refusal.contains("lost its loaded predecessor")),
        "{witness:?}"
    );
    assert!(witness.mismatch_keeps_custody, "{witness:?}");
    assert_ne!(
        witness.lease_generations.0, witness.lease_generations.1,
        "{witness:?}"
    );
    assert!(
        witness
            .stale_generation_refusal
            .as_deref()
            .is_some_and(|refusal| refusal.contains("lost its loaded predecessor")),
        "{witness:?}"
    );
    assert!(witness.stale_keeps_custody, "{witness:?}");
    assert!(witness.loaded_follows_successor, "{witness:?}");
    assert!(witness.root_follows_successor, "{witness:?}");
    assert!(!witness.predecessor_resolves, "{witness:?}");
    assert!(witness.repeat_refusal.is_some(), "{witness:?}");
    assert_eq!(witness.saved_identity, witness.successor_identity);
}

/// A fork child opens the ELF through its ring table and executes it through
/// the proc fd path while its parent waits for the successor's exit.
#[test]
fn production_child_execs_through_its_proc_fd_path() {
    let dir = tempfile::tempdir().expect("exec fixture directory");
    let successor = dir.path().join("successor");
    let marker = kvm_pool_fixture::assemble_fixture("native_exec_marker.S", &[]);
    carrick_test_support::executable::write_executable_mode(&successor, &marker, 0o700);
    let define = format!("-DSUCCESSOR_PATH=\"{}\"", successor.display());
    let caller =
        kvm_pool_fixture::assemble_fixture("native_fork_exec.S", &[&define, "-DEXEC_FD_PATH"]);
    let program =
        carrick_mem::elf::ElfProgram::load(&caller, 62, &|_| None).expect("exec caller ELF");
    let mut dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
    dispatcher.set_fs_backend(Box::new(
        carrick_vfs::fs_backend::HostFsBackend::from_path(std::path::Path::new("/"))
            .expect("host filesystem"),
    ));
    // Keep the loaded lane as the root and child's allowed CPU, as in the
    // native_fork_exec fixture's pathname and errno cases.
    let outcome =
        kvm_pool_fixture::try_run_program_with_dispatcher(&program, 32, 1, |_| {}, dispatcher)
            .map_err(|failure| failure.error)
            .expect("production fork-child exec");
    assert_eq!(
        (outcome.run.exit_code, outcome.run.stdout.as_slice()),
        (0, b"X\n".as_slice()),
        "the child should run the successor: 38 is ENOSYS, 91 is a setup failure"
    );
    assert!(outcome.run.stderr.is_empty());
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

#[test]
fn production_image_rejects_fixture_syscalls() {
    let production = PathBuf::from(env!("CARRICK_X86_CPL0_IMAGE"));
    let bytes = std::fs::read(&production).expect("production CPL0 image built");
    let fixture = PathBuf::from(env!("CARRICK_X86_CPL0_FIXTURE_IMAGE"));
    let fixture_bytes = std::fs::read(&fixture).expect("fixture CPL0 image built");
    // The fixture observer's own symbol and opaque words prove that its
    // dispatch body is absent. Negative errno values are valid production
    // data, so they cannot serve as fixture-dispatch witnesses.
    let fixture_elf = goblin::elf::Elf::parse(&fixture_bytes).expect("fixture ELF symbols");
    let production_elf = goblin::elf::Elf::parse(&bytes).expect("production ELF symbols");
    let symbol = |elf: &goblin::elf::Elf<'_>, name: &str| {
        elf.syms
            .iter()
            .find(|symbol| elf.strtab.get_at(symbol.st_name) == Some(name))
    };
    let production_entry = symbol(&production_elf, "carrick_x86_enter")
        .expect("production entry symbol must remain linked");
    assert!(
        production_elf.program_headers.iter().any(|header| {
            header.p_type == goblin::elf::program_header::PT_LOAD
                && production_entry.st_value >= header.p_vaddr
                && production_entry.st_value < header.p_vaddr + header.p_filesz
        }),
        "production entry must occupy a LOAD segment"
    );
    for name in [
        "carrick_x86_fixture_dispatch_witness",
        "CARRICK_X86_FIXTURE_DISPATCH_WITNESSES",
    ] {
        assert!(
            symbol(&fixture_elf, name).is_some(),
            "fixture symbol missing: {name}"
        );
        assert!(
            symbol(&production_elf, name).is_none(),
            "fixture symbol linked: {name}"
        );
    }
    let witness_symbol = symbol(&fixture_elf, "CARRICK_X86_FIXTURE_DISPATCH_WITNESSES")
        .expect("fixture witness symbol");
    assert_eq!(witness_symbol.st_size, 16);
    let load = fixture_elf
        .program_headers
        .iter()
        .find(|header| {
            header.p_type == goblin::elf::program_header::PT_LOAD
                && witness_symbol.st_value >= header.p_vaddr
                && witness_symbol.st_value + witness_symbol.st_size
                    <= header.p_vaddr + header.p_filesz
        })
        .expect("witness is in fixture LOAD bytes");
    let offset = (load.p_offset + witness_symbol.st_value - load.p_vaddr) as usize;
    let plan =
        carrick_mem::elf::plan_elf_load_bytes_for(&bytes, 62).expect("production CPL0 load image");
    for word in fixture_bytes[offset..offset + witness_symbol.st_size as usize].chunks_exact(8) {
        assert!(
            !plan.segments.iter().any(|segment| {
                let start = segment.file_offset as usize;
                let end = start + segment.file_size as usize;
                bytes[start..end].windows(8).any(|window| window == word)
            }),
            "production image contains a fixture dispatch witness"
        );
    }
    // Admit a real initial MM before testing the production syscall boundary.
    // The fixture bootstrap's task rows do not authorize a native process.
    let mut probe = vec![0x48, 0xb8]; // movabs rax, synthetic fixture ordinal
    probe.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
    probe.extend_from_slice(&[
        0x0f, 0x05, 0x48, 0x83, 0xf8, 0xda, // syscall; cmp rax,-ENOSYS
        0x75, 0x0e, // jne failure
        0xbf, 7, 0, 0, 0, 0xb8, 0xe7, 0, 0, 0, 0x0f, 0x05, 0x0f, 0x0b, 0xbf, 9, 0, 0, 0, 0xb8,
        0xe7, 0, 0, 0, 0x0f, 0x05, 0x0f, 0x0b,
    ]);
    let elf = production_probe_elf(&probe);
    let outcome = run_pool_fixture(&elf, 8);
    assert_eq!(outcome.run.exit_code, 7);
    assert_eq!(outcome.physical.initial_execution_witness().unwrap().1, 0);
    assert_eq!(outcome.physical.refusal_overflow_count().unwrap(), 1);
}

#[test]
fn production_image_has_no_anonymous_injection_statics() {
    let bytes = std::fs::read(env!("CARRICK_X86_CPL0_IMAGE")).expect("production CPL0 image");
    let image = goblin::elf::Elf::parse(&bytes).expect("production CPL0 symbols");
    for forbidden in [
        "INJECT_ROOT_BUSY",
        "INJECT_EDITOR_BUSY",
        "INJECT_PREPARED_CONFLICT",
        "INJECT_METADATA_REQUIRED",
        "ANONYMOUS_WAIT_HANDBACKS",
        "METADATA_ON_REPROBE",
        "CAUGHT_SIGNAL_ON_PARK",
    ] {
        assert!(
            image.syms.iter().all(|symbol| image
                .strtab
                .get_at(symbol.st_name)
                .is_none_or(|name| !name.contains(forbidden))),
            "production image contains test injection static {forbidden}"
        );
    }
}

#[test]
fn production_image_refuses_anonymous_injection_ordinals() {
    let mut code = Vec::new();
    let mut failures = Vec::new();
    for ordinal in 0xffff_ffff_ffff_fe10..=0xffff_ffff_ffff_fe17 {
        append_mov(&mut code, &[0x48, 0xb8], ordinal);
        code.extend_from_slice(&[0x0f, 0x05]);
        append_result_check(&mut code, &mut failures, -38);
    }
    append_mov(&mut code, &[0x48, 0xbf], 7);
    append_mov(&mut code, &[0x48, 0xb8], 231);
    code.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let failure = code.len();
    append_mov(&mut code, &[0x48, 0xbf], 9);
    append_mov(&mut code, &[0x48, 0xb8], 231);
    code.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    for branch in failures {
        let delta = i32::try_from(failure - (branch + 4)).unwrap();
        code[branch..branch + 4].copy_from_slice(&delta.to_le_bytes());
    }

    let outcome = run_pool_fixture(&production_probe_elf(&code), 16);
    assert_eq!(outcome.run.exit_code, 7);
    assert_eq!(outcome.run.terminating_signal, None);
    assert_eq!(outcome.physical.refusal_overflow_count().unwrap(), 8);
}

#[test]
fn production_interrupt_boot_serves_an_ordinary_syscall() {
    // Production entry requires an admitted initial MM and scheduler record.
    // Keep the ordinary syscall and refusal checks on that real launch path.
    let mut probe = vec![
        0xbf, 0x45, 0x23, 0, 0, 0xbe, 24, 0, 0, 0, 0xb8, 0x11, 1, 0, 0, 0x0f, 0x05, 0x48, 0xb8,
    ];
    probe.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
    probe.extend_from_slice(&[
        0x0f, 0x05, 0x48, 0x83, 0xf8, 0xda, 0x75, 0x0e, 0xbf, 7, 0, 0, 0, 0xb8, 0xe7, 0, 0, 0,
        0x0f, 0x05, 0x0f, 0x0b, 0xbf, 9, 0, 0, 0, 0xb8, 0xe7, 0, 0, 0, 0x0f, 0x05, 0x0f, 0x0b,
    ]);
    let elf = production_probe_elf(&probe);
    let outcome = run_pool_fixture(&elf, 8);
    assert_eq!(outcome.run.exit_code, 7);
    assert_eq!(outcome.physical.refusal_overflow_count().unwrap(), 1);
    assert_eq!(outcome.physical.robust_list_head(0).unwrap(), 0x2345);
}

/// Test-support ordinal; see `carrick-x86-cpl0`'s `test_support`.
const INJECT_BLOCK_SIGUSR1_AT_SECOND_CHECKPOINT: u64 = 0xffff_ffff_ffff_fe1e;

#[derive(Clone, Copy, PartialEq, Eq)]
enum CloneProbe {
    Plain,
    /// The parent sends signal 0 to the child's tid.
    KillSignalZero,
    /// The child sends SIGUSR1 to its own tid, then blocks it before its
    /// checkpoint; the parked parent must be the member that takes it.
    KillKicksEveryMember,
    /// glibc's `pthread_join` shape from the Docker oracle (#2124): the
    /// parent joins with shared `FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME`
    /// (op 265), NULL timeout and `FUTEX_BITSET_MATCH_ANY`. Linux answers 0,
    /// or EAGAIN when the child already cleared the word; any other errno
    /// aborts glibc.
    GlibcPthreadJoin,
}

/// A real guest birth, handshake and nonfinal raw exit. No fixture-image
/// ordinals, preseeded members or host-answered clone can satisfy this probe.
fn production_thread_clone_probe(mode: CloneProbe) -> Vec<u8> {
    fn mov(code: &mut Vec<u8>, register: &[u8], value: u64) {
        code.extend_from_slice(register);
        code.extend_from_slice(&value.to_le_bytes());
    }
    fn branch(code: &mut Vec<u8>, opcode: u8) -> usize {
        code.extend_from_slice(&[0x0f, opcode]);
        let at = code.len();
        code.extend_from_slice(&0_i32.to_le_bytes());
        at
    }
    fn target(code: &mut [u8], at: usize, destination: usize) {
        let delta = i32::try_from(destination).unwrap() - i32::try_from(at + 4).unwrap();
        code[at..at + 4].copy_from_slice(&delta.to_le_bytes());
    }
    // One bounded FUTEX_WAIT (shared key for the kernel clear-tid wake). A racing publication may return EAGAIN;
    // the caller checks the actual word after either completion. No retry loop.
    fn wait(code: &mut Vec<u8>) {
        mov(code, &[0x48, 0xbe], 0);
        code.extend_from_slice(&[0x4d, 0x8d, 0x54, 0x24, 0x20]); // r10 = &timeout
        mov(code, &[0x48, 0xb8], 202);
        code.extend_from_slice(&[0x0f, 0x05]);
    }
    let mut code = Vec::new();
    let mut failures = Vec::new();
    // mmap(NULL, 3 pages, RW, PRIVATE|ANONYMOUS, -1, 0).
    for (register, value) in [
        (&[0x48, 0xbf][..], 0),
        (&[0x48, 0xbe], 0x3000),
        (&[0x48, 0xba], 3),
        (&[0x49, 0xba], 0x22),
        (&[0x49, 0xb8], u64::MAX),
        (&[0x49, 0xb9], 0),
        (&[0x48, 0xb8], 9),
    ] {
        mov(&mut code, register, value);
    }
    code.extend_from_slice(&[0x0f, 0x05, 0x48, 0x85, 0xc0]);
    failures.push(branch(&mut code, 0x88)); // js failure
    code.extend_from_slice(&[0x49, 0x89, 0xc4]); // r12 = shared data
    code.extend_from_slice(&[0x49, 0xc7, 0x44, 0x24, 0x20, 5, 0, 0, 0]); // timeout.tv_sec=5
    mov(&mut code, &[0x48, 0xb8], 186); // gettid before birth
    code.extend_from_slice(&[0x0f, 0x05, 0x49, 0x89, 0xc6]); // r14 = parent tid
    // glibc thread flags plus CHILD_SETTID: one shared parent/child tid word at +0.
    mov(&mut code, &[0x48, 0xbf], 0x013d_0f00);
    code.extend_from_slice(&[0x49, 0x8d, 0xb4, 0x24, 0xf0, 0x2f, 0, 0]); // child stack
    code.extend_from_slice(&[0x4c, 0x89, 0xe2]); // rdx = parent_tid
    code.extend_from_slice(&[0x4d, 0x89, 0xe2]); // r10 = child_tid (x86 order)
    code.extend_from_slice(&[0x4d, 0x8d, 0x84, 0x24, 0, 1, 0, 0]); // r8 = TLS
    mov(&mut code, &[0x48, 0xb8], 56);
    code.extend_from_slice(&[0x0f, 0x05, 0x48, 0x85, 0xc0]);
    let child = branch(&mut code, 0x84); // jz child
    let clone_error = branch(&mut code, 0x88); // js report errno
    code.extend_from_slice(&[0x49, 0x89, 0xc5]); // r13 = returned child tid
    code.extend_from_slice(&[0x41, 0x3b, 0x04, 0x24]); // cmp eax,[r12] (PARENT_SETTID)
    failures.push(branch(&mut code, 0x85));
    code.extend_from_slice(&[0x4c, 0x39, 0xf0]); // cmp rax,r14 (distinct tids)
    failures.push(branch(&mut code, 0x84));
    if mode == CloneProbe::KillSignalZero {
        // The child stays live behind the existing bounded handshake.
        // kill(child_tid, 0) must accept a nonleader namespace TID.
        code.extend_from_slice(&[0x4c, 0x89, 0xef]); // rdi = r13 (child tid)
        mov(&mut code, &[0x48, 0xbe], 0);
        mov(&mut code, &[0x48, 0xb8], 62);
        code.extend_from_slice(&[0x0f, 0x05, 0x48, 0x85, 0xc0]);
        failures.push(branch(&mut code, 0x85));
    }
    let mut handler_fixups = Vec::new();
    if mode == CloneProbe::KillKicksEveryMember {
        // sigaction {handler, SA_RESTORER, restorer, mask} at data+0x40.
        for (offset, flags) in [(0x40_u8, false), (0x50, true)] {
            code.extend_from_slice(&[0x48, 0x8d, 0x05]); // lea rax,[rip+target]
            handler_fixups.push(code.len());
            code.extend_from_slice(&0_i32.to_le_bytes());
            code.extend_from_slice(&[0x49, 0x89, 0x44, 0x24, offset]);
            if flags {
                code.extend_from_slice(&[0x49, 0xc7, 0x44, 0x24, 0x48, 0, 0, 0, 0x04]);
            }
        }
        mov(&mut code, &[0x48, 0xbf], 10); // SIGUSR1
        code.extend_from_slice(&[0x49, 0x8d, 0xb4, 0x24, 0x40, 0, 0, 0]);
        mov(&mut code, &[0x48, 0xba], 0);
        mov(&mut code, &[0x49, 0xba], 8);
        mov(&mut code, &[0x48, 0xb8], 13);
        code.extend_from_slice(&[0x0f, 0x05, 0x48, 0x85, 0xc0]);
        failures.push(branch(&mut code, 0x85));
    }
    // Parent ran after clone. Release the child's bounded handshake wait.
    code.extend_from_slice(&[0x41, 0xc7, 0x44, 0x24, 0x0c, 1, 0, 0, 0]);
    code.extend_from_slice(&[0x49, 0x8d, 0x7c, 0x24, 0x0c]);
    mov(&mut code, &[0x48, 0xbe], 1); // FUTEX_WAKE
    mov(&mut code, &[0x48, 0xba], 1);
    mov(&mut code, &[0x48, 0xb8], 202);
    code.extend_from_slice(&[0x0f, 0x05]);
    if mode == CloneProbe::GlibcPthreadJoin {
        // The handshake may not have parked yet: both 0 and 1 are legal.
        // Check this synchronous return unconditionally, so a lost rax
        // result cannot hide behind which side wins the later join race.
        code.extend_from_slice(&[0x48, 0x83, 0xf8, 1]); // cmp rax,1
        failures.push(branch(&mut code, 0x87)); // ja failure (also rejects errnos)
    }
    if mode == CloneProbe::KillKicksEveryMember {
        // The parent stays in user mode, SIGUSR1 unblocked, making no
        // syscall (so no signal checkpoint of its own). Only a kick can pull
        // it into the kernel to run the handler. The spin bound is a failure
        // deadline, not a poll: a kill that kicks the parent ends it at once.
        mov(&mut code, &[0x48, 0xb9], 1 << 33);
        let spin = code.len();
        code.extend_from_slice(&[0x41, 0x83, 0x7c, 0x24, 0x10, 1]); // handler count == 1
        let done = branch(&mut code, 0x84);
        code.extend_from_slice(&[0x48, 0xff, 0xc9]); // dec rcx
        let again = branch(&mut code, 0x85);
        target(&mut code, again, spin);
        let out = code.len();
        target(&mut code, done, out);
        code.extend_from_slice(&[0x41, 0x83, 0x7c, 0x24, 0x10, 1]);
        failures.push(branch(&mut code, 0x85));
        mov(&mut code, &[0x48, 0xbf], 7);
        mov(&mut code, &[0x48, 0xb8], 231);
        code.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    }
    // Join the child using its CHILD_CLEARTID word.
    code.extend_from_slice(&[0x4c, 0x89, 0xe7, 0x4c, 0x89, 0xea]);
    match mode {
        CloneProbe::GlibcPthreadJoin => {
            mov(&mut code, &[0x48, 0xbe], 265);
            mov(&mut code, &[0x49, 0xba], 0); // r10 = NULL timeout
            mov(&mut code, &[0x49, 0xb9], 0xffff_ffff); // r9 = val3
            mov(&mut code, &[0x48, 0xb8], 202);
            code.extend_from_slice(&[0x0f, 0x05, 0x48, 0x85, 0xc0]); // test rax,rax
            let joined = branch(&mut code, 0x84);
            code.extend_from_slice(&[0x48, 0x83, 0xf8, 0xf5]); // only EAGAIN (-11) remains
            failures.push(branch(&mut code, 0x85));
            let joined_pc = code.len();
            target(&mut code, joined, joined_pc);
        }
        _ => wait(&mut code), // the same deadline
    }
    code.extend_from_slice(&[0x48, 0x83, 0xf8, 0x92]); // timeout is failure (-110)
    failures.push(branch(&mut code, 0x84));
    code.extend_from_slice(&[0x41, 0x83, 0x3c, 0x24, 0]);
    failures.push(branch(&mut code, 0x85));
    code.extend_from_slice(&[0x45, 0x39, 0x6c, 0x24, 8]); // child gettid == clone result
    failures.push(branch(&mut code, 0x85));
    mov(&mut code, &[0x48, 0xb8], 186); // surviving parent's gettid after child exit
    code.extend_from_slice(&[0x0f, 0x05, 0x4c, 0x39, 0xf0]);
    failures.push(branch(&mut code, 0x85));
    mov(&mut code, &[0x48, 0xbf], 7);
    mov(&mut code, &[0x48, 0xb8], 231);
    code.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let child_pc = code.len();
    target(&mut code, child, child_pc);
    // Child cannot exit until the parent has run after the birth.
    code.extend_from_slice(&[0x49, 0x8d, 0x7c, 0x24, 0x0c]);
    mov(&mut code, &[0x48, 0xba], 0);
    wait(&mut code);
    code.extend_from_slice(&[0x48, 0x83, 0xf8, 0x92]); // timeout is failure (-110)
    failures.push(branch(&mut code, 0x84));
    code.extend_from_slice(&[0x41, 0x83, 0x7c, 0x24, 0x0c, 1]);
    failures.push(branch(&mut code, 0x85));
    mov(&mut code, &[0x48, 0xb8], 186);
    code.extend_from_slice(&[0x0f, 0x05, 0x41, 0x89, 0x44, 0x24, 8]);
    if mode == CloneProbe::KillKicksEveryMember {
        // kill(own tid, SIGUSR1) with this member eligible when recipients
        // are enumerated and SIGUSR1 blocked again before its checkpoint.
        code.extend_from_slice(&[0x41, 0x8b, 0x7c, 0x24, 8]); // edi = own tid
        mov(
            &mut code,
            &[0x48, 0xb8],
            INJECT_BLOCK_SIGUSR1_AT_SECOND_CHECKPOINT,
        );
        code.extend_from_slice(&[0x0f, 0x05]);
        code.extend_from_slice(&[0x41, 0x8b, 0x7c, 0x24, 8]);
        mov(&mut code, &[0x48, 0xbe], 10);
        mov(&mut code, &[0x48, 0xb8], 62);
        code.extend_from_slice(&[0x0f, 0x05, 0x48, 0x85, 0xc0]);
        failures.push(branch(&mut code, 0x85));
        // Stay parked (bounded) with SIGUSR1 blocked until the parent ends
        // the process.
        code.extend_from_slice(&[0x49, 0x8d, 0x7c, 0x24, 0x18]);
        mov(&mut code, &[0x48, 0xba], 0);
        wait(&mut code);
    }
    mov(&mut code, &[0x48, 0xbf], 0);
    mov(&mut code, &[0x48, 0xb8], 60); // raw exit: only this thread dies
    code.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let error_pc = code.len();
    target(&mut code, clone_error, error_pc);
    code.extend_from_slice(&[0x48, 0xf7, 0xd8, 0x48, 0x89, 0xc7]); // exit_group(-clone_result)
    mov(&mut code, &[0x48, 0xb8], 231);
    code.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let failure_pc = code.len();
    for at in failures {
        target(&mut code, at, failure_pc);
    }
    mov(&mut code, &[0x48, 0xbf], 9);
    mov(&mut code, &[0x48, 0xb8], 231);
    code.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    if let [handler_at, restorer_at] = handler_fixups[..] {
        let here = code.len();
        target(&mut code, handler_at, here);
        code.extend_from_slice(&[0x41, 0xff, 0x44, 0x24, 0x10, 0xc3]); // inc [data+0x10]; ret
        let here = code.len();
        target(&mut code, restorer_at, here);
        code.extend_from_slice(&[0xb8, 15, 0, 0, 0, 0x0f, 0x05]); // rt_sigreturn
    }
    production_probe_elf(&code)
}

#[test]
fn production_clone_thread_runs_and_exits_without_ending_parent() {
    let outcome = run_pool_fixture(&production_thread_clone_probe(CloneProbe::Plain), 32);
    assert_eq!(
        outcome.run.exit_code, 7,
        "guest clone/lifecycle failed (clone errors are reported as errno numbers)"
    );
    assert_eq!(outcome.run.terminating_signal, None);
    assert_eq!(outcome.physical.initial_execution_witness().unwrap().1, 0);
    assert_eq!(
        outcome
            .physical
            .refusal_count(carrick_abi::NativeNr(56))
            .unwrap(),
        0,
        "clone must be served in ring"
    );
}

#[test]
fn production_kill_probe_resolves_a_live_nonleader_tid() {
    let outcome = run_pool_fixture(
        &production_thread_clone_probe(CloneProbe::KillSignalZero),
        32,
    );
    assert_eq!(
        outcome.run.exit_code, 7,
        "kill(nonleader_tid, 0) must succeed"
    );
    assert_eq!(outcome.run.terminating_signal, None);
}

/// `kill(tid, SIGUSR1)` names a nonleader that is eligible when recipients are
/// enumerated and has blocked SIGUSR1 before its own checkpoint. The signal
/// stays in the process inbox, so the only way the parent, spinning in user
/// mode with no checkpoint of its own, runs the handler is that the kill
/// kicked it too. A named-only kick leaves it spinning until its bound
/// expires, which the probe reports as exit 9.
#[test]
fn production_kill_nonleader_tid_kicks_every_eligible_member() {
    let outcome = run_instrumented_pool_fixture(
        &production_thread_clone_probe(CloneProbe::KillKicksEveryMember),
        64,
    );
    assert_eq!(
        outcome.run.exit_code, 7,
        "the parked sibling must be interrupted and consume SIGUSR1 once"
    );
    assert_eq!(outcome.run.terminating_signal, None);
}

/// glibc's `pthread_join` futex is served in ring and woken by the child's
/// clear-child-tid exit (#2124); ENOSYS made glibc abort with "The futex
/// facility returned an unexpected error code".
#[test]
fn production_glibc_pthread_join_futex_is_served_in_ring() {
    let outcome = run_pool_fixture(
        &production_thread_clone_probe(CloneProbe::GlibcPthreadJoin),
        32,
    );
    assert_eq!(
        outcome.run.exit_code, 7,
        "glibc join wait failed (exit 9: an errno other than 0/EAGAIN, or a live tid word)"
    );
    assert_eq!(outcome.run.terminating_signal, None);
    assert_eq!(
        outcome
            .physical
            .refusal_count(carrick_abi::NativeNr(202))
            .unwrap(),
        0,
        "futex must be served in ring"
    );
}

/// Synchronous completions must replace __NR_futex in rax, including the
/// already-cleared join word: no child scheduling can choose this result.
#[test]
fn production_futex_synchronous_results_replace_rax() {
    fn mov(code: &mut Vec<u8>, register: &[u8], value: u64) {
        code.extend_from_slice(register);
        code.extend_from_slice(&value.to_le_bytes());
    }
    let mut code = Vec::new();
    for (register, value) in [
        (&[0x48, 0xbf][..], 0),
        (&[0x48, 0xbe], 0x1000),
        (&[0x48, 0xba], 3),
        (&[0x49, 0xba], 0x22),
        (&[0x49, 0xb8], u64::MAX),
        (&[0x49, 0xb9], 0),
        (&[0x48, 0xb8], 9),
    ] {
        mov(&mut code, register, value);
    }
    code.extend_from_slice(&[0x0f, 0x05, 0x49, 0x89, 0xc4]); // mmap; r12 = zero word
    let mut failures = Vec::new();
    for (op, expected_word, mask, result, fault) in [
        (265, 42, 0xffff_ffff, -11_i64, false),
        (1, 1, 0, 0, false),
        (265, 42, 0, -22, false),
        (128, 42, 0, -14, true),
    ] {
        code.extend_from_slice(&[0x4c, 0x89, 0xe7]); // rdi = r12
        if fault {
            mov(&mut code, &[0x48, 0xbf], 0);
        }
        mov(&mut code, &[0x48, 0xbe], op);
        mov(&mut code, &[0x48, 0xba], expected_word);
        mov(&mut code, &[0x49, 0xba], 0);
        mov(&mut code, &[0x49, 0xb9], mask);
        mov(&mut code, &[0x48, 0xb8], 202);
        code.extend_from_slice(&[0x0f, 0x05, 0x48, 0x3d]);
        code.extend_from_slice(&(result as i32).to_le_bytes());
        code.extend_from_slice(&[0x0f, 0x85]);
        failures.push(code.len());
        code.extend_from_slice(&0_i32.to_le_bytes());
    }
    mov(&mut code, &[0x48, 0xbf], 7);
    mov(&mut code, &[0x48, 0xb8], 231);
    code.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let failed = code.len();
    for at in failures {
        let delta = i32::try_from(failed).unwrap() - i32::try_from(at + 4).unwrap();
        code[at..at + 4].copy_from_slice(&delta.to_le_bytes());
    }
    mov(&mut code, &[0x48, 0xbf], 9);
    mov(&mut code, &[0x48, 0xb8], 231);
    code.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let outcome = run_pool_fixture(&production_probe_elf(&code), 32);
    assert_eq!(
        outcome.run.exit_code, 7,
        "synchronous futex result was lost"
    );
    assert_eq!(outcome.run.terminating_signal, None);
}

/// A sole native thread must resume a timed futex with Linux ETIMEDOUT;
/// signal-wait EAGAIN is a different personality completion.
#[test]
fn production_native_futex_timeout_returns_etimedout() {
    fn mov(code: &mut Vec<u8>, register: &[u8], value: u64) {
        code.extend_from_slice(register);
        code.extend_from_slice(&value.to_le_bytes());
    }
    let mut code = Vec::new();
    for (register, value) in [
        (&[0x48, 0xbf][..], 0),
        (&[0x48, 0xbe], 0x1000),
        (&[0x48, 0xba], 3),
        (&[0x49, 0xba], 0x22),
        (&[0x49, 0xb8], u64::MAX),
        (&[0x49, 0xb9], 0),
        (&[0x48, 0xb8], 9),
    ] {
        mov(&mut code, register, value);
    }
    code.extend_from_slice(&[0x0f, 0x05, 0x49, 0x89, 0xc4]); // mmap; r12=data
    // Zero seconds, one millisecond. The native deadline owner must expire
    // the real wait; no timing assertion, polling or retry is used.
    code.extend_from_slice(&[0x49, 0xc7, 0x44, 0x24, 0x28, 0x40, 0x42, 0x0f, 0]);
    code.extend_from_slice(&[0x4c, 0x89, 0xe7]); // rdi=data
    mov(&mut code, &[0x48, 0xbe], 0); // FUTEX_WAIT on private anonymous storage
    mov(&mut code, &[0x48, 0xba], 0);
    code.extend_from_slice(&[0x4d, 0x8d, 0x54, 0x24, 0x20]);
    mov(&mut code, &[0x48, 0xb8], 202);
    code.extend_from_slice(&[0x0f, 0x05, 0x48, 0x83, 0xf8, 0x92]); // cmp rax,-110
    code.extend_from_slice(&[
        0x75, 0x0e, 0xbf, 7, 0, 0, 0, 0xb8, 0xe7, 0, 0, 0, 0x0f, 0x05, 0x0f, 0x0b, 0xbf, 9, 0, 0,
        0, 0xb8, 0xe7, 0, 0, 0, 0x0f, 0x05, 0x0f, 0x0b,
    ]);
    let outcome = run_pool_fixture(&production_probe_elf(&code), 16);
    assert_eq!(
        outcome.run.exit_code, 7,
        "native futex timeout must be errno 110"
    );
    assert_eq!(outcome.run.terminating_signal, None);
    assert_eq!(
        outcome
            .physical
            .refusal_count(carrick_abi::NativeNr(202))
            .unwrap(),
        0
    );
}

/// Test-support arming stays inside the CPL0 image. The following mmap still
/// enters through the production Linux syscall boundary and must retain its
/// exact call across one reservation-root refusal.
#[test]
fn production_anonymous_root_busy_once_parks_and_completes() {
    const INJECT_ROOT_BUSY_ONCE: u64 = 0xffff_ffff_ffff_fe10;
    const INJECT_WAIT_PARK_CENSUS: u64 = 0xffff_ffff_ffff_fe13;

    let mut code = vec![0x48, 0xb8]; // movabs rax, test-support injection
    let mut failures = Vec::new();
    code.extend_from_slice(&INJECT_ROOT_BUSY_ONCE.to_le_bytes());
    code.extend_from_slice(&[0x0f, 0x05]);
    // mmap(NULL, one page, RW, PRIVATE|ANONYMOUS, -1, 0).
    for (register, value) in [
        (&[0x48, 0xbf][..], 0),
        (&[0x48, 0xbe], 0x1000),
        (&[0x48, 0xba], 3),
        (&[0x49, 0xba], 0x22),
        (&[0x49, 0xb8], u64::MAX),
        (&[0x49, 0xb9], 0),
        (&[0x48, 0xb8], 9),
    ] {
        code.extend_from_slice(register);
        code.extend_from_slice(&value.to_le_bytes());
    }
    code.extend_from_slice(&[
        0x0f, 0x05, // syscall
        0x48, 0x85, 0xc0, // test rax,rax
        0x0f, 0x88, // js failure
    ]);
    failures.push(code.len());
    code.extend_from_slice(&0_i32.to_le_bytes());
    code.extend_from_slice(&[0x48, 0xb8]); // movabs rax, park census
    code.extend_from_slice(&INJECT_WAIT_PARK_CENSUS.to_le_bytes());
    code.extend_from_slice(&[
        0x0f, 0x05, // syscall
        0x48, 0x83, 0xf8, 1, // cmp rax,1
        0x0f, 0x85, // jne failure
    ]);
    failures.push(code.len());
    code.extend_from_slice(&0_i32.to_le_bytes());
    code.extend_from_slice(&[
        0xbf, 7, 0, 0, 0, // mov edi,7
        0xb8, 0xe7, 0, 0, 0, // mov eax,exit_group
        0x0f, 0x05, 0x0f, 0x0b, // syscall; ud2
        0xbf, 9, 0, 0, 0, // failure: mov edi,9
        0xb8, 0xe7, 0, 0, 0, // mov eax,exit_group
        0x0f, 0x05, 0x0f, 0x0b,
    ]);
    let failure = code.len() - 14;
    for branch in failures {
        let delta = i32::try_from(failure - (branch + 4)).unwrap();
        code[branch..branch + 4].copy_from_slice(&delta.to_le_bytes());
    }

    let outcome = run_instrumented_pool_fixture(&production_probe_elf(&code), 32);
    assert_eq!(
        outcome.run.exit_code,
        7,
        "mmap must complete after replay: {}",
        String::from_utf8_lossy(&outcome.run.stderr)
    );
    assert_eq!(outcome.run.terminating_signal, None);
    assert_eq!(
        outcome
            .physical
            .refusal_count(carrick_abi::NativeNr(222))
            .unwrap(),
        0,
        "mmap completion is not a counted refusal"
    );
    assert_eq!(
        outcome.physical.refusal_overflow_count().unwrap(),
        0,
        "the test-only injection must not enter production refusal accounting"
    );
}

/// A real munmap reaches the shared editor admission, parks on one injected
/// owner, and replays without falling out to the host or refusal accounting.
#[test]
fn production_anonymous_editor_busy_once_parks_and_completes() {
    const INJECT_EDITOR_BUSY_ONCE: u64 = 0xffff_ffff_ffff_fe11;
    const INJECT_WAIT_PARK_CENSUS: u64 = 0xffff_ffff_ffff_fe13;

    let mut code = Vec::new();
    let mut failures = Vec::new();
    // mmap(NULL, one page, RW, PRIVATE|ANONYMOUS, -1, 0), retain in r12.
    for (register, value) in [
        (&[0x48, 0xbf][..], 0),
        (&[0x48, 0xbe], 0x1000),
        (&[0x48, 0xba], 3),
        (&[0x49, 0xba], 0x22),
        (&[0x49, 0xb8], u64::MAX),
        (&[0x49, 0xb9], 0),
        (&[0x48, 0xb8], 9),
    ] {
        code.extend_from_slice(register);
        code.extend_from_slice(&value.to_le_bytes());
    }
    code.extend_from_slice(&[0x0f, 0x05, 0x48, 0x85, 0xc0, 0x0f, 0x88]);
    failures.push(code.len());
    code.extend_from_slice(&0_i32.to_le_bytes());
    code.extend_from_slice(&[0x49, 0x89, 0xc4, 0x48, 0xb8]); // mov r12,rax; movabs rax
    code.extend_from_slice(&INJECT_EDITOR_BUSY_ONCE.to_le_bytes());
    code.extend_from_slice(&[0x0f, 0x05]);
    code.extend_from_slice(&[0x4c, 0x89, 0xe7]); // mov rdi,r12
    append_mov(&mut code, &[0x48, 0xbe], 0x1000);
    append_mov(&mut code, &[0x48, 0xb8], 11); // munmap
    code.extend_from_slice(&[0x0f, 0x05]);
    append_result_check(&mut code, &mut failures, 0);
    append_mov(&mut code, &[0x48, 0xb8], INJECT_WAIT_PARK_CENSUS);
    code.extend_from_slice(&[0x0f, 0x05]);
    append_result_check(&mut code, &mut failures, 1);
    append_mov(&mut code, &[0x48, 0xbf], 7);
    append_mov(&mut code, &[0x48, 0xb8], 231);
    code.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let failure = code.len();
    append_mov(&mut code, &[0x48, 0xbf], 9);
    append_mov(&mut code, &[0x48, 0xb8], 231);
    code.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    for branch in failures {
        let delta = i32::try_from(failure - (branch + 4)).unwrap();
        code[branch..branch + 4].copy_from_slice(&delta.to_le_bytes());
    }

    let outcome = run_instrumented_pool_fixture(&production_probe_elf(&code), 32);
    assert_eq!(outcome.run.exit_code, 7);
    assert_eq!(outcome.run.terminating_signal, None);
    assert_eq!(
        outcome
            .physical
            .refusal_count(carrick_abi::NativeNr(215))
            .unwrap(),
        0
    );
    assert_eq!(outcome.physical.refusal_overflow_count().unwrap(), 0);
}

/// #1808 finding 1 on x86 CPL0: a production fork child's 1 ms nanosleep
/// parks; when its timer wakes it, the injected second clock read still lags
/// behind the deadline and every later read is real. The sleep's one complete
/// decision re-parks on the same deadline and returns 0, never the
/// rt_sigtimedwait EAGAIN (-11, exit 111).
#[test]
fn serial_host_native_child_sleep_deadline_crossing_between_checks_returns_zero() {
    instrumented_sleep_witness(
        "serial_host_native_child_sleep_deadline_crossing_between_checks_returns_zero",
        &["-DSLEEP_CROSSING=1"],
    );
}

/// #1808 finding 2 on x86 CPL0: SIGUSR1 (caught) is published through the
/// production ingress owner once the child's 1 s nanosleep has parked. The
/// resumed sleep's decision (deadline not passed, signal deliverable) returns
/// EINTR through the retained output, the handler runs, and the unslept
/// interval is in rem (a private anonymous page the child wrote).
#[test]
fn serial_host_native_child_sleep_eintr_writes_the_remainder() {
    instrumented_sleep_witness(
        "serial_host_native_child_sleep_eintr_writes_the_remainder",
        &["-DSLEEP_EINTR=1"],
    );
}

/// #1808 finding 2 on x86 CPL0: as above, with the next exact-MM user write
/// (the rem copy) Busy once, on the owned and the direct copy path alike. The
/// EINTR answer and its bytes stay retained across the carrier crossing and
/// are written afterwards; the guest then reads the injected-copy census and
/// requires one refusal and one owned rerun (else exit 92). A direct rem copy
/// cannot retain the refused answer, so it fails this witness.
#[test]
fn serial_host_native_child_sleep_eintr_retains_a_busy_remainder() {
    instrumented_sleep_witness(
        "serial_host_native_child_sleep_eintr_retains_a_busy_remainder",
        &["-DSLEEP_EINTR=1", "-DSLEEP_BUSY=1"],
    );
}

/// As above with an untouched (lazy) anonymous rem page. It also fails with
/// the pre-#1836 direct copy: the x86 carrier cannot back a lazy page for a
/// kernel write after a signal wakes the child.
#[test]
#[ignore = "#1984: x86 kernel write to a lazy page after a signal wake"]
fn serial_host_native_child_sleep_eintr_writes_a_lazy_remainder() {
    instrumented_sleep_witness(
        "serial_host_native_child_sleep_eintr_writes_a_lazy_remainder",
        &["-DSLEEP_EINTR=1", "-DSLEEP_REM_LAZY=1"],
    );
}

/// As above with a copy-on-write `.data` rem page the parent wrote before
/// fork: the child's EINTR remainder breaks COW and the parent's page keeps
/// its bytes.
#[test]
fn serial_host_native_child_sleep_eintr_writes_a_cow_remainder() {
    instrumented_sleep_witness(
        "serial_host_native_child_sleep_eintr_writes_a_cow_remainder",
        &["-DSLEEP_EINTR=1", "-DSLEEP_REM_COW=1"],
    );
}

fn instrumented_sleep_witness(test: &str, flags: &[&str]) {
    // Bounded in a child test process: a lost wake must fail, never hang CI.
    if !in_bounded_child(test, Duration::from_secs(20)) {
        return;
    }
    let elf = kvm_pool_fixture::assemble_fixture("native_child_sleep_witness.S", flags);
    let outcome = run_instrumented_pool_fixture(&elf, 128);
    assert_eq!(
        outcome.run.exit_code,
        8,
        "child sleep result (100 + n is errno n): {}",
        String::from_utf8_lossy(&outcome.run.stderr)
    );
    assert_eq!(outcome.run.terminating_signal, None);
    assert!(outcome.run.stdout.is_empty());
}

/// A caught signal enters through the production x86 signal owner after the
/// real anonymous munmap has parked.  The guest handler returns through
/// rt_sigreturn, the saved syscall instruction re-executes, and munmap
/// completes rather than reporting EINTR.
#[test]
fn production_anonymous_caught_signal_returns_and_reexecutes() {
    run_anonymous_caught_signal_probe(false, false);
}

/// #3694: the same caught signal, and its handler takes a user page fault
/// that has to wait: it first-touches a fresh anonymous page with the MM
/// editor held, as a sibling thread's edit holds it in Go (`go build` at 4
/// CPUs: `runtime.setg` under `sigtrampgo` and `runtime.doSigPreempt`
/// faulting with an interrupted edit's replay token on the record). The
/// interrupted munmap's operation is still on the record while the handler
/// borrows execution, so the fault cannot install a second one. It is "not
/// now": the fault parks on the editor's release by the record's link alone
/// (the second counted park), the release resumes the handler at the
/// faulting write, the handler returns, and munmap re-executes with its
/// operation. Before the fix the park's admission found the operation slot
/// occupied and the `#PF` entry ended the carrier with
/// `kernel fault policy refused: reason 0x9`.
#[test]
fn production_fault_in_a_signal_handler_parks_behind_the_interrupted_edit() {
    run_anonymous_caught_signal_probe(false, true);
}

/// #3043: the same caught signal, but its handler-frame copy finds the MM
/// editor held again, as a sibling thread's edit holds it in Go. The
/// interrupted munmap's operation is still on the record while the handler
/// borrows execution. The deferred frame copy is "not now": it must park on
/// the editor's release (the second counted park), then deliver the handler
/// once with munmap's operation back on the record (the handler reads it),
/// and munmap re-executes. Before the fix the park found the record's
/// operation slot occupied, quarantined the service (`OwnerWaitParkRefused`)
/// and the scheduler raised `fatal_boot` at its signal-return checkpoint.
#[test]
fn production_anonymous_caught_signal_frame_copy_parks_behind_retained_edit() {
    run_anonymous_caught_signal_probe(true, false);
}

fn run_anonymous_caught_signal_probe(frame_held: bool, handler_faults: bool) {
    const INJECT_EDITOR_BUSY_ONCE: u64 = 0xffff_ffff_ffff_fe11;
    /// What the handler's faulting write stores: distinct from the 0x5a the
    /// stack pre-touch writes and from a fresh page's zero.
    const HANDLER_WRITE: u8 = 0x6b;
    const INJECT_CAUGHT_SIGNAL_ON_PARK: u64 = 0xffff_ffff_ffff_fe17;
    const INJECT_CAUGHT_SIGNAL_ON_PARK_FRAME_HELD: u64 = 0xffff_ffff_ffff_fe55;
    const INJECT_WAIT_PARK_CENSUS: u64 = 0xffff_ffff_ffff_fe13;
    const INJECT_OPERATION_TOKEN_ACTIVE: u64 = 0xffff_ffff_ffff_fe54;
    const IMAGE_BASE: u64 = 0x0040_00b0;

    let mut code = Vec::new();
    let mut failures = Vec::new();
    for (register, value) in [
        (&[0x48, 0xbf][..], 0),
        (&[0x48, 0xbe], 0x1000),
        (&[0x48, 0xba], 3),
        (&[0x49, 0xba], 0x22),
        (&[0x49, 0xb8], u64::MAX),
        (&[0x49, 0xb9], 0),
        (&[0x48, 0xb8], 9),
    ] {
        append_mov(&mut code, register, value);
    }
    code.extend_from_slice(&[0x0f, 0x05, 0x48, 0x85, 0xc0, 0x0f, 0x88]);
    failures.push(code.len());
    code.extend_from_slice(&0_i32.to_le_bytes());
    code.extend_from_slice(&[0x49, 0x89, 0xc4]); // mov r12,rax
    // A second anonymous page, never touched before the handler writes it.
    // The mmap arguments are still in their registers.
    let mut fault_page_pointers = Vec::new();
    if handler_faults {
        append_mov(&mut code, &[0x48, 0xb8], 9);
        code.extend_from_slice(&[0x0f, 0x05, 0x48, 0x85, 0xc0, 0x0f, 0x88]);
        failures.push(code.len());
        code.extend_from_slice(&0_i32.to_le_bytes());
        code.extend_from_slice(&[0x48, 0xba]); // movabs rdx,fault page word
        fault_page_pointers.push(code.len());
        code.extend_from_slice(&0_u64.to_le_bytes());
        code.extend_from_slice(&[0x48, 0x89, 0x02]); // mov [rdx],rax
    }

    // This probe carries a private writable ELF stack because the KVM pool
    // fixture intentionally has no host-backed anonymous-fault service.
    code.extend_from_slice(&[0x48, 0xbc]); // movabs rsp,stack
    let stack_pointer = code.len();
    code.extend_from_slice(&0_u64.to_le_bytes());

    // Prove every page later used by the signal frame is resident and writable
    // before signal delivery, so a delivery failure cannot be mistaken for a
    // fixture mapping hole.
    for offset in (0x4000_u64..=0xe000).step_by(0x1000) {
        append_mov(&mut code, &[0x48, 0xb8], IMAGE_BASE + offset);
        code.extend_from_slice(&[0xc6, 0x00, 0x5a]); // mov byte ptr [rax],0x5a
    }

    // Install a fixture-private alternate stack in the writable ELF segment.
    // Reading the action back below proves the real rt_sigaction entry retained
    // the exact handler before the injected signal reaches production ingress.
    code.extend_from_slice(&[0x48, 0xbf]); // movabs rdi,stack_t
    let altstack_pointer = code.len();
    code.extend_from_slice(&0_u64.to_le_bytes());
    code.extend_from_slice(&[0x31, 0xf6]); // xor esi,esi
    append_mov(&mut code, &[0x48, 0xb8], 131); // sigaltstack
    code.extend_from_slice(&[0x0f, 0x05]);
    append_result_check(&mut code, &mut failures, 0);

    append_mov(&mut code, &[0x48, 0xbf], 10); // SIGUSR1
    code.extend_from_slice(&[0x48, 0xbe]); // movabs rsi,action
    let action_pointer = code.len();
    code.extend_from_slice(&0_u64.to_le_bytes());
    code.extend_from_slice(&[0x31, 0xd2]); // xor edx,edx
    append_mov(&mut code, &[0x49, 0xba], 8); // kernel sigset size
    append_mov(&mut code, &[0x48, 0xb8], 13); // rt_sigaction
    code.extend_from_slice(&[0x0f, 0x05]);
    append_result_check(&mut code, &mut failures, 0);

    append_mov(&mut code, &[0x48, 0xbf], 10); // SIGUSR1
    code.extend_from_slice(&[0x31, 0xf6]); // xor esi,esi
    code.extend_from_slice(&[0x48, 0xba]); // movabs rdx,queried action
    let queried_action_pointer = code.len();
    code.extend_from_slice(&0_u64.to_le_bytes());
    append_mov(&mut code, &[0x49, 0xba], 8);
    append_mov(&mut code, &[0x48, 0xb8], 13); // rt_sigaction
    code.extend_from_slice(&[0x0f, 0x05]);
    append_result_check(&mut code, &mut failures, 0);
    code.extend_from_slice(&[0x48, 0xb8]); // movabs rax,handler
    let expected_handler = code.len();
    code.extend_from_slice(&0_u64.to_le_bytes());
    code.extend_from_slice(&[0x48, 0x39, 0x02, 0x0f, 0x85]); // cmp [rdx],rax; jne failure
    failures.push(code.len());
    code.extend_from_slice(&0_i32.to_le_bytes());
    append_mov(&mut code, &[0x48, 0xb8], 0x0c00_0000);
    code.extend_from_slice(&[0x48, 0x39, 0x42, 8, 0x0f, 0x85]); // cmp [rdx+8],rax
    failures.push(code.len());
    code.extend_from_slice(&0_i32.to_le_bytes());
    code.extend_from_slice(&[0x48, 0xb8]); // movabs rax,restorer
    let expected_restorer = code.len();
    code.extend_from_slice(&0_u64.to_le_bytes());
    code.extend_from_slice(&[0x48, 0x39, 0x42, 16, 0x0f, 0x85]); // cmp [rdx+16],rax
    failures.push(code.len());
    code.extend_from_slice(&0_i32.to_le_bytes());

    let inject = if frame_held {
        INJECT_CAUGHT_SIGNAL_ON_PARK_FRAME_HELD
    } else {
        INJECT_CAUGHT_SIGNAL_ON_PARK
    };
    append_mov(&mut code, &[0x48, 0xb8], inject);
    code.extend_from_slice(&[0x0f, 0x05]);
    append_result_check(&mut code, &mut failures, 0);
    code.extend_from_slice(&[0x4c, 0x89, 0xe7]); // mov rdi,r12
    append_mov(&mut code, &[0x48, 0xbe], 0x1000);
    append_mov(&mut code, &[0x48, 0xb8], 11); // munmap
    code.extend_from_slice(&[0x0f, 0x05]);
    append_result_check(&mut code, &mut failures, 0);
    // The handler ran exactly once (it counts in its own word).
    code.extend_from_slice(&[0x48, 0xb8]); // movabs rax,handler count
    let check_count_pointer = code.len();
    code.extend_from_slice(&0_u64.to_le_bytes());
    code.extend_from_slice(&[0x48, 0x8b, 0x00]); // mov rax,[rax]
    append_result_check(&mut code, &mut failures, 1);
    // The handler saw the interrupted munmap's operation on its record; a
    // miss exits 11, apart from every other check.
    code.extend_from_slice(&[0x48, 0xb8]); // movabs rax,operation word
    let check_operation_pointer = code.len();
    code.extend_from_slice(&0_u64.to_le_bytes());
    code.extend_from_slice(&[0x48, 0x8b, 0x00]); // mov rax,[rax]
    let mut operation_failures = Vec::new();
    append_result_check(&mut code, &mut operation_failures, 1);
    // The handler's faulting write landed in the fresh page; a miss exits
    // 12, apart from every other check.
    let mut write_failures = Vec::new();
    if handler_faults {
        code.extend_from_slice(&[0x48, 0xb8]); // movabs rax,fault page word
        fault_page_pointers.push(code.len());
        code.extend_from_slice(&0_u64.to_le_bytes());
        code.extend_from_slice(&[0x48, 0x8b, 0x00]); // mov rax,[rax]
        code.extend_from_slice(&[0x0f, 0xb6, 0x00]); // movzx eax,byte ptr [rax]
        append_result_check(&mut code, &mut write_failures, HANDLER_WRITE as i8);
    }
    // The munmap's park, and with the frame held the frame copy's own park
    // or, with a faulting handler, the fault's own park.
    append_mov(&mut code, &[0x48, 0xb8], INJECT_WAIT_PARK_CENSUS);
    code.extend_from_slice(&[0x0f, 0x05]);
    append_result_check(
        &mut code,
        &mut failures,
        if frame_held || handler_faults { 2 } else { 1 },
    );
    append_mov(&mut code, &[0x48, 0xbf], 7);
    append_mov(&mut code, &[0x48, 0xb8], 231);
    code.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let failure = code.len();
    append_mov(&mut code, &[0x48, 0xbf], 9);
    append_mov(&mut code, &[0x48, 0xb8], 231);
    code.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    for branch in failures {
        let delta = i32::try_from(failure - (branch + 4)).unwrap();
        code[branch..branch + 4].copy_from_slice(&delta.to_le_bytes());
    }
    let operation_failure = code.len();
    append_mov(&mut code, &[0x48, 0xbf], 11);
    append_mov(&mut code, &[0x48, 0xb8], 231);
    code.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    for branch in operation_failures {
        let delta = i32::try_from(operation_failure - (branch + 4)).unwrap();
        code[branch..branch + 4].copy_from_slice(&delta.to_le_bytes());
    }
    let write_failure = code.len();
    append_mov(&mut code, &[0x48, 0xbf], 12);
    append_mov(&mut code, &[0x48, 0xb8], 231);
    code.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    for branch in write_failures {
        let delta = i32::try_from(write_failure - (branch + 4)).unwrap();
        code[branch..branch + 4].copy_from_slice(&delta.to_le_bytes());
    }

    let handler = IMAGE_BASE + code.len() as u64;
    // The handler first records whether the interrupted munmap's operation
    // is on its record while it borrows execution. With the frame held, the
    // park moved that operation into the retained delivery, so a 1 here
    // proves the rerun put it back (#3043).
    append_mov(&mut code, &[0x48, 0xb8], INJECT_OPERATION_TOKEN_ACTIVE);
    code.extend_from_slice(&[0x0f, 0x05]);
    code.extend_from_slice(&[0x48, 0xba]); // movabs rdx,operation word
    let handler_operation_pointer = code.len();
    code.extend_from_slice(&0_u64.to_le_bytes());
    code.extend_from_slice(&[0x48, 0x89, 0x02]); // mov [rdx],rax
    if handler_faults {
        // Hold the MM editor for the next acquisition, then first-touch the
        // fresh page: the fault has to wait while munmap's operation is on
        // this record.
        append_mov(&mut code, &[0x48, 0xb8], INJECT_EDITOR_BUSY_ONCE);
        code.extend_from_slice(&[0x0f, 0x05]);
        code.extend_from_slice(&[0x48, 0xb8]); // movabs rax,fault page word
        fault_page_pointers.push(code.len());
        code.extend_from_slice(&0_u64.to_le_bytes());
        code.extend_from_slice(&[0x48, 0x8b, 0x00]); // mov rax,[rax]
        code.extend_from_slice(&[0xc6, 0x00, HANDLER_WRITE]); // mov byte ptr [rax],imm8
    }
    code.extend_from_slice(&[0x48, 0xb8]); // movabs rax,handler count
    let handler_count_pointer = code.len();
    code.extend_from_slice(&0_u64.to_le_bytes());
    code.extend_from_slice(&[0x48, 0xff, 0x00]); // inc qword ptr [rax]
    code.push(0xc3); // ret to the kernel-provided SA_RESTORER address
    let restorer = IMAGE_BASE + code.len() as u64;
    code.extend_from_slice(&[0xb8, 15, 0, 0, 0, 0x0f, 0x05, 0x0f, 0x0b]);
    while code.len() % 8 != 0 {
        code.push(0x90);
    }
    let handler_count = IMAGE_BASE + code.len() as u64;
    code.extend_from_slice(&0_u64.to_le_bytes());
    let handler_operation = IMAGE_BASE + code.len() as u64;
    code.extend_from_slice(&u64::MAX.to_le_bytes());
    let fault_page_word = IMAGE_BASE + code.len() as u64;
    code.extend_from_slice(&0_u64.to_le_bytes());
    for pointer in fault_page_pointers {
        code[pointer..pointer + 8].copy_from_slice(&fault_page_word.to_le_bytes());
    }
    code[check_count_pointer..check_count_pointer + 8]
        .copy_from_slice(&handler_count.to_le_bytes());
    code[handler_count_pointer..handler_count_pointer + 8]
        .copy_from_slice(&handler_count.to_le_bytes());
    code[check_operation_pointer..check_operation_pointer + 8]
        .copy_from_slice(&handler_operation.to_le_bytes());
    code[handler_operation_pointer..handler_operation_pointer + 8]
        .copy_from_slice(&handler_operation.to_le_bytes());
    let action = IMAGE_BASE + code.len() as u64;
    code.extend_from_slice(&handler.to_le_bytes());
    code.extend_from_slice(&0x0c00_0000_u64.to_le_bytes()); // SA_RESTORER | SA_ONSTACK
    code.extend_from_slice(&restorer.to_le_bytes());
    code.extend_from_slice(&0_u64.to_le_bytes());
    let queried_action = IMAGE_BASE + code.len() as u64;
    code.extend_from_slice(&[0; 32]);
    let altstack_record = IMAGE_BASE + code.len() as u64;
    let altstack_base = IMAGE_BASE + 0x4000;
    let altstack_size = 0xb000_u64;
    code.extend_from_slice(&altstack_base.to_le_bytes());
    code.extend_from_slice(&0_u64.to_le_bytes());
    code.extend_from_slice(&altstack_size.to_le_bytes());
    code[action_pointer..action_pointer + 8].copy_from_slice(&action.to_le_bytes());
    code[queried_action_pointer..queried_action_pointer + 8]
        .copy_from_slice(&queried_action.to_le_bytes());
    code[expected_handler..expected_handler + 8].copy_from_slice(&handler.to_le_bytes());
    code[expected_restorer..expected_restorer + 8].copy_from_slice(&restorer.to_le_bytes());
    code[altstack_pointer..altstack_pointer + 8].copy_from_slice(&altstack_record.to_le_bytes());
    code.resize(0x1_0000, 0);
    let stack = IMAGE_BASE + 0xfff0;
    code[stack_pointer..stack_pointer + 8].copy_from_slice(&stack.to_le_bytes());

    let mut elf = production_probe_elf(&code);
    elf[68..72].copy_from_slice(&7_u32.to_le_bytes()); // fixture-private RWX load segment
    let file_size = elf.len() as u64;
    elf[104..112].copy_from_slice(&file_size.to_le_bytes());
    let outcome = run_instrumented_pool_fixture(&elf, 32);
    assert_eq!(
        outcome.run.exit_code,
        7,
        "frame_held={frame_held} handler_faults={handler_faults}: caught signal must deliver once, with munmap's operation on its record (exit 11 if not), a faulting handler's write must land (exit 12 if not), and munmap must replay without EINTR: {}",
        String::from_utf8_lossy(&outcome.run.stderr)
    );
    assert_eq!(outcome.run.terminating_signal, None);
}

/// A real mprotect reaches the shared prepared-overlap check, parks on the
/// one injected conflict, and applies the permission change after replay.
#[test]
fn production_anonymous_prepared_conflict_once_parks_and_completes() {
    const INJECT_PREPARED_CONFLICT_ONCE: u64 = 0xffff_ffff_ffff_fe12;
    const INJECT_WAIT_PARK_CENSUS: u64 = 0xffff_ffff_ffff_fe13;

    let mut code = Vec::new();
    let mut failures = Vec::new();
    for (register, value) in [
        (&[0x48, 0xbf][..], 0),
        (&[0x48, 0xbe], 0x1000),
        (&[0x48, 0xba], 3),
        (&[0x49, 0xba], 0x22),
        (&[0x49, 0xb8], u64::MAX),
        (&[0x49, 0xb9], 0),
        (&[0x48, 0xb8], 9),
    ] {
        code.extend_from_slice(register);
        code.extend_from_slice(&value.to_le_bytes());
    }
    code.extend_from_slice(&[0x0f, 0x05, 0x48, 0x85, 0xc0, 0x0f, 0x88]);
    failures.push(code.len());
    code.extend_from_slice(&0_i32.to_le_bytes());
    code.extend_from_slice(&[0x49, 0x89, 0xc4, 0x48, 0xb8]);
    code.extend_from_slice(&INJECT_PREPARED_CONFLICT_ONCE.to_le_bytes());
    code.extend_from_slice(&[0x0f, 0x05]);
    code.extend_from_slice(&[0x4c, 0x89, 0xe7]);
    append_mov(&mut code, &[0x48, 0xbe], 0x1000);
    append_mov(&mut code, &[0x48, 0xba], 1); // PROT_READ
    append_mov(&mut code, &[0x48, 0xb8], 10); // mprotect
    code.extend_from_slice(&[0x0f, 0x05]);
    append_result_check(&mut code, &mut failures, 0);
    append_mov(&mut code, &[0x48, 0xb8], INJECT_WAIT_PARK_CENSUS);
    code.extend_from_slice(&[0x0f, 0x05]);
    append_result_check(&mut code, &mut failures, 1);
    append_mov(&mut code, &[0x48, 0xbf], 7);
    append_mov(&mut code, &[0x48, 0xb8], 231);
    code.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let failure = code.len();
    append_mov(&mut code, &[0x48, 0xbf], 9);
    append_mov(&mut code, &[0x48, 0xb8], 231);
    code.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    for branch in failures {
        let delta = i32::try_from(failure - (branch + 4)).unwrap();
        code[branch..branch + 4].copy_from_slice(&delta.to_le_bytes());
    }

    let outcome = run_instrumented_pool_fixture(&production_probe_elf(&code), 32);
    assert_eq!(outcome.run.exit_code, 7);
    assert_eq!(outcome.run.terminating_signal, None);
    assert_eq!(
        outcome
            .physical
            .refusal_count(carrick_abi::NativeNr(226))
            .unwrap(),
        0
    );
    assert_eq!(outcome.physical.refusal_overflow_count().unwrap(), 0);
}

/// Metadata capacity is provisioned synchronously inside the shared
/// anonymous owner. It is never converted into a per-MM parked wait.
#[test]
fn production_anonymous_metadata_required_provisions_without_park() {
    const INJECT_WAIT_PARK_CENSUS: u64 = 0xffff_ffff_ffff_fe13;
    const INJECT_METADATA_REQUIRED_ONCE: u64 = 0xffff_ffff_ffff_fe14;

    let mut code = Vec::new();
    let mut failures = Vec::new();
    append_mov(&mut code, &[0x48, 0xb8], INJECT_METADATA_REQUIRED_ONCE);
    code.extend_from_slice(&[0x0f, 0x05]);
    append_result_check(&mut code, &mut failures, 0);
    for (register, value) in [
        (&[0x48, 0xbf][..], 0),
        (&[0x48, 0xbe], 0x1000),
        (&[0x48, 0xba], 3),
        (&[0x49, 0xba], 0x22),
        (&[0x49, 0xb8], u64::MAX),
        (&[0x49, 0xb9], 0),
        (&[0x48, 0xb8], 9),
    ] {
        append_mov(&mut code, register, value);
    }
    code.extend_from_slice(&[
        0x0f, 0x05, // mmap
        0x48, 0x85, 0xc0, // test rax,rax
        0x0f, 0x88, // js failure
    ]);
    failures.push(code.len());
    code.extend_from_slice(&0_i32.to_le_bytes());
    append_mov(&mut code, &[0x48, 0xb8], INJECT_WAIT_PARK_CENSUS);
    code.extend_from_slice(&[0x0f, 0x05]);
    append_result_check(&mut code, &mut failures, 0);
    append_mov(&mut code, &[0x48, 0xbf], 7);
    append_mov(&mut code, &[0x48, 0xb8], 231);
    code.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let failure = code.len();
    append_mov(&mut code, &[0x48, 0xbf], 9);
    append_mov(&mut code, &[0x48, 0xb8], 231);
    code.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    for branch in failures {
        let delta = i32::try_from(failure - (branch + 4)).unwrap();
        code[branch..branch + 4].copy_from_slice(&delta.to_le_bytes());
    }

    let outcome = run_instrumented_pool_fixture(&production_probe_elf(&code), 32);
    assert_eq!(outcome.run.exit_code, 7);
    assert_eq!(outcome.run.terminating_signal, None);
    assert_eq!(
        outcome
            .physical
            .refusal_count(carrick_abi::NativeNr(222))
            .unwrap(),
        0
    );
    assert_eq!(outcome.physical.refusal_overflow_count().unwrap(), 0);
}

/// A refused replay settlement after a committed mmap is an ownership failure
/// no errno repairs: the guest must never see EFAULT; the run fails fatally.
#[test]
fn production_anonymous_failed_replay_settlement_is_fatal_not_efault() {
    const INJECT_REPLAY_SETTLEMENT_REFUSAL_ONCE: u64 = 0xffff_ffff_ffff_fe1d;

    let mut code = Vec::new();
    append_mov(
        &mut code,
        &[0x48, 0xb8],
        INJECT_REPLAY_SETTLEMENT_REFUSAL_ONCE,
    );
    code.extend_from_slice(&[0x0f, 0x05, 0x48, 0x85, 0xc0, 0x0f, 0x85]); // jnz unarmed
    let unarmed = code.len();
    code.extend_from_slice(&0_i32.to_le_bytes());
    for (register, value) in [
        (&[0x48, 0xbf][..], 0),
        (&[0x48, 0xbe], 0x1000),
        (&[0x48, 0xba], 3),
        (&[0x49, 0xba], 0x22),
        (&[0x49, 0xb8], u64::MAX),
        (&[0x49, 0xb9], 0),
        (&[0x48, 0xb8], 9),
    ] {
        append_mov(&mut code, register, value);
    }
    code.extend_from_slice(&[0x0f, 0x05]); // mmap
    // Reaching here means the guest observed a return: exit with 14 for
    // EFAULT, 7 for anything else. Neither is acceptable.
    code.extend_from_slice(&[0x48, 0x83, 0xf8, 0xf2, 0x75]); // cmp rax,-14; jne
    code.push(0x18);
    append_mov(&mut code, &[0x48, 0xbf], 14);
    append_mov(&mut code, &[0x48, 0xb8], 231);
    code.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let other = code.len();
    append_mov(&mut code, &[0x48, 0xbf], 7);
    append_mov(&mut code, &[0x48, 0xb8], 231);
    code.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let skip = code.len();
    append_mov(&mut code, &[0x48, 0xbf], 9);
    append_mov(&mut code, &[0x48, 0xb8], 231);
    code.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let delta = i32::try_from(skip - (unarmed + 4)).unwrap();
    code[unarmed..unarmed + 4].copy_from_slice(&delta.to_le_bytes());
    let _ = other;

    match try_run_instrumented_pool_fixture(&production_probe_elf(&code), 32) {
        // The refusal is the carrier's typed fatal, named at its raising
        // site (`fatal_reservation` in the CPL0 anonymous venue, #2853).
        Err(error) => assert!(
            error.to_string().contains("CPL0 fatal exit at ")
                && error.to_string().contains("src/anonymous.rs:")
                && error.to_string().contains(": fatal_boot"),
            "settlement refusal must ring the fatal doorbell (port 0xcc), not return an errno: {error}"
        ),
        Ok(outcome) => panic!(
            "guest survived a failed settlement with exit {} (14 = EFAULT)",
            outcome.run.exit_code
        ),
    }
}

#[test]
fn production_anonymous_contention_then_metadata_provisions_without_second_park() {
    anonymous_metadata_reprobe(false);
}

#[test]
fn production_anonymous_release_to_idle_peer_preserves_wake() {
    anonymous_metadata_reprobe(true);
}

fn anonymous_metadata_reprobe(order_peer_idle: bool) {
    const INJECT_EDITOR_BUSY_ONCE: u64 = 0xffff_ffff_ffff_fe11;
    const INJECT_WAIT_PARK_CENSUS: u64 = 0xffff_ffff_ffff_fe13;
    const INJECT_WAIT_HANDBACK_CENSUS: u64 = 0xffff_ffff_ffff_fe15;
    const INJECT_METADATA_ON_REPROBE_ONCE: u64 = 0xffff_ffff_ffff_fe16;

    let mut code = Vec::new();
    let mut failures = Vec::new();
    if order_peer_idle {
        append_mov(&mut code, &[0x48, 0xb8], 0xffff_ffff_ffff_fe18);
        code.extend_from_slice(&[0x0f, 0x05]);
        append_result_check(&mut code, &mut failures, 0);
    }
    for ordinal in [INJECT_EDITOR_BUSY_ONCE, INJECT_METADATA_ON_REPROBE_ONCE] {
        append_mov(&mut code, &[0x48, 0xb8], ordinal);
        code.extend_from_slice(&[0x0f, 0x05]);
        append_result_check(&mut code, &mut failures, 0);
    }
    for (register, value) in [
        (&[0x48, 0xbf][..], 0),
        (&[0x48, 0xbe], 0x1000),
        (&[0x48, 0xba], 3),
        (&[0x49, 0xba], 0x22),
        (&[0x49, 0xb8], u64::MAX),
        (&[0x49, 0xb9], 0),
        (&[0x48, 0xb8], 9),
    ] {
        append_mov(&mut code, register, value);
    }
    code.extend_from_slice(&[0x0f, 0x05, 0x48, 0x85, 0xc0, 0x0f, 0x88]);
    failures.push(code.len());
    code.extend_from_slice(&0_i32.to_le_bytes());
    append_mov(&mut code, &[0x48, 0xb8], INJECT_WAIT_PARK_CENSUS);
    code.extend_from_slice(&[0x0f, 0x05]);
    append_result_check(&mut code, &mut failures, 1);
    append_mov(&mut code, &[0x48, 0xb8], INJECT_WAIT_HANDBACK_CENSUS);
    code.extend_from_slice(&[0x0f, 0x05]);
    append_result_check(&mut code, &mut failures, 0);
    append_mov(&mut code, &[0x48, 0xbf], 7);
    append_mov(&mut code, &[0x48, 0xb8], 231);
    code.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let failure = code.len();
    append_mov(&mut code, &[0x48, 0xbf], 9);
    append_mov(&mut code, &[0x48, 0xb8], 231);
    code.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    for branch in failures {
        let delta = i32::try_from(failure - (branch + 4)).unwrap();
        code[branch..branch + 4].copy_from_slice(&delta.to_le_bytes());
    }

    let outcome = run_instrumented_pool_fixture(&production_probe_elf(&code), 32);
    assert_eq!(outcome.run.exit_code, 7);
    assert_eq!(outcome.run.terminating_signal, None);
    assert_eq!(outcome.physical.refusal_overflow_count().unwrap(), 0);
    let counters = outcome.physical.syscall_counters().unwrap();
    assert_eq!(
        counters.forwarded[222].load(std::sync::atomic::Ordering::Relaxed),
        0,
        "metadata reprobe must not record a handback"
    );
    let execution = outcome
        .run
        .report
        .execution_witness
        .as_ref()
        .expect("KVM execution witness");
    assert_eq!(execution.host_forwards, 0, "metadata replay left the ring");
    assert!(execution.host_forward_families.is_empty());
}

/// Production Linux entry, including first touch and partial-range retirement.
/// No fixture syscall or host mmap-family fallback can satisfy this witness.
#[test]
fn production_anonymous_protect_and_partial_unmap_stay_in_ring() {
    let image = std::fs::read(env!("CARRICK_X86_CPL0_IMAGE")).unwrap();
    let image = goblin::elf::Elf::parse(&image).unwrap();
    let unsupported = image
        .syms
        .iter()
        .find(|symbol| {
            image.strtab.get_at(symbol.st_name) == Some("CARRICK_CPL0_ISA_UNSUPPORTED_FORWARDS")
                && symbol.st_size == 8
        })
        .expect("loaded production image diagnostic counter")
        .st_value;
    for fault in [0, 1, 2] {
        let mut code = Vec::new();
        let mut failures = Vec::new();
        let mut denied_pc = None;
        fn mov(code: &mut Vec<u8>, register: &[u8], value: u64) {
            code.extend_from_slice(register);
            code.extend_from_slice(&value.to_le_bytes());
        }
        fn check(code: &mut Vec<u8>, failures: &mut Vec<usize>, expected: i8) {
            code.extend_from_slice(&[0x48, 0x83, 0xf8, expected as u8]); // cmp rax, imm8
            code.extend_from_slice(&[0x0f, 0x85]); // jne failure
            failures.push(code.len());
            code.extend_from_slice(&0_i32.to_le_bytes());
        }
        // mmap(NULL, 3 pages, RW, PRIVATE|ANONYMOUS, -1, 0).
        for (register, value) in [
            (&[0x48, 0xbf][..], 0),
            (&[0x48, 0xbe], 0x3000),
            (&[0x48, 0xba], 3),
            (&[0x49, 0xba], 0x22),
            (&[0x49, 0xb8], u64::MAX),
            (&[0x49, 0xb9], 0),
            (&[0x48, 0xb8], 9),
        ] {
            mov(&mut code, register, value);
        }
        code.extend_from_slice(&[0x0f, 0x05, 0x49, 0x89, 0xc4]); // syscall; mov r12, rax
        // Populate each page before narrowing; a bad mmap faults here.
        for offset in [0_i32, 0x1000, 0x2000] {
            code.extend_from_slice(&[0x41, 0xc6, 0x84, 0x24]);
            code.extend_from_slice(&offset.to_le_bytes());
            code.push(0x35);
        }
        code.extend_from_slice(&[0x4c, 0x89, 0xe7]); // mov rdi, r12
        mov(&mut code, &[0x48, 0xbe], 0x3000);
        mov(&mut code, &[0x48, 0xba], 1);
        mov(&mut code, &[0x48, 0xb8], 10);
        code.extend_from_slice(&[0x0f, 0x05]);
        check(&mut code, &mut failures, 0);
        code.extend_from_slice(&[0x49, 0x0f, 0xb6, 0x04, 0x24]); // movzx rax, byte [r12]
        check(&mut code, &mut failures, 0x35);
        if fault == 1 {
            // A no-op mprotect lets this forbidden store proceed and exits 7.
            denied_pc = Some(0x4000b0 + code.len() as u64);
            code.extend_from_slice(&[0x41, 0xc6, 0x04, 0x24, 0x71]);
        }
        // Retire only the middle page.
        code.extend_from_slice(&[0x49, 0x8d, 0xbc, 0x24, 0, 0x10, 0, 0]);
        mov(&mut code, &[0x48, 0xbe], 0x1000);
        mov(&mut code, &[0x48, 0xb8], 11);
        code.extend_from_slice(&[0x0f, 0x05]);
        check(&mut code, &mut failures, 0);
        // Both outer pages must survive the partial unmap.
        for offset in [0_i32, 0x2000] {
            code.extend_from_slice(&[0x49, 0x0f, 0xb6, 0x84, 0x24]);
            code.extend_from_slice(&offset.to_le_bytes());
            check(&mut code, &mut failures, 0x35);
        }
        if fault == 2 {
            // A no-op munmap exposes the old middle byte and exits 7.
            denied_pc = Some(0x4000b0 + code.len() as u64);
            code.extend_from_slice(&[0x49, 0x0f, 0xb6, 0x84, 0x24, 0, 0x10, 0, 0]);
        }
        // An unmapped range outside the pending physical return must report
        // ENOMEM(12), not counted ENOSYS.
        code.extend_from_slice(&[0x49, 0x8d, 0xbc, 0x24, 0, 0x50, 0, 0]);
        mov(&mut code, &[0x48, 0xb8], 10);
        code.extend_from_slice(&[0x0f, 0x05]);
        check(&mut code, &mut failures, -12);
        code.extend_from_slice(&[0x49, 0x8d, 0x7c, 0x24, 1]); // lea rdi,[r12+1]
        mov(&mut code, &[0x48, 0xb8], 10);
        code.extend_from_slice(&[0x0f, 0x05]);
        check(&mut code, &mut failures, -22);
        // Exit status identifies a completely checked workload.
        mov(&mut code, &[0x48, 0xbf], 7);
        mov(&mut code, &[0x48, 0xb8], 231);
        code.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
        let failure = code.len();
        mov(&mut code, &[0x48, 0xbf], 9);
        mov(&mut code, &[0x48, 0xb8], 231);
        code.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
        for branch in failures {
            let delta = i32::try_from(failure - (branch + 4)).unwrap();
            code[branch..branch + 4].copy_from_slice(&delta.to_le_bytes());
        }
        let outcome = run_pool_fixture(&production_probe_elf(&code), 32);
        if fault == 0 {
            assert_eq!(outcome.run.exit_code, 7);
            assert_eq!(outcome.run.terminating_signal, None);
        } else {
            assert_eq!(outcome.run.terminating_signal, Some(libc::SIGSEGV));
            assert!(outcome.fault_record.is_none(), "SIGSEGV stays in ring");
            let expected_error = if fault == 1 { 7 } else { 4 };
            assert!(
                (0..2).any(|cpu| {
                    let (active, _, error, pc, reason) =
                        outcome.physical.user_fault_state(cpu).unwrap();
                    active == 1
                        && error & 7 == expected_error
                        && Some(pc) == denied_pc
                        && reason == 0
                }),
                "the exact denied instruction must fault with the expected P/W/U bits"
            );
        }
        assert_eq!(
            outcome
                .physical
                .supervisor_diagnostic_counter(carrick_guest_arch::KernelVa::new(unsupported),)
                .unwrap(),
            0,
            "no ISA-unsupported forwards"
        );
        assert_eq!(outcome.physical.initial_execution_witness().unwrap().1, 0);
        for canonical in [215, 222, 226] {
            assert_eq!(
                outcome
                    .physical
                    .refusal_count(carrick_abi::NativeNr(canonical))
                    .unwrap(),
                0
            );
        }
    }
}

fn program(calls: &[(u64, u64)]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for &(head, len) in calls {
        bytes.extend_from_slice(&[0x48, 0xbb]); // mov rbx, per-call state
        bytes.extend_from_slice(&head.to_le_bytes());
        bytes.push(0x53); // push rbx: syscall must capture this live user SP
        bytes.extend_from_slice(&[0x48, 0xbf]); // mov rdi, head
        bytes.extend_from_slice(&head.to_le_bytes());
        bytes.extend_from_slice(&[0x48, 0xbe]); // mov rsi, len
        bytes.extend_from_slice(&len.to_le_bytes());
        bytes.extend_from_slice(&[0xb8, 0x11, 0x01, 0, 0, 0x0f, 0x05]); // native 273; syscall
        bytes.extend_from_slice(&[0x48, 0x89, 0xc7, 0x48, 0xb8]); // mov rdi, rax; observation
        bytes.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
        bytes.extend_from_slice(&[0x0f, 0x05]);
        bytes.push(0x5b); // pop rbx after observation resumes
    }
    bytes.extend_from_slice(&[0x0f, 0x0b]); // running past the fixture is a fault
    bytes
}

#[test]
fn shared_kernel_mmu_reports_live_cr3_root() {
    let mut program = vec![0x48, 0xb8]; // mov rax, fixture MMU observation
    program.extend_from_slice(&OBSERVE_MMU_ROOT.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x48, 0x89, 0xc7, 0x48, 0xb8]);
    program.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let mut carrier =
        Cpl0Carrier::boot(physical_inventory(), &image(), [&program, &program]).expect("KVM image");
    for task in 0..2 {
        let observed = carrier
            .observe(task)
            .expect("MMU root read and observation");
        assert_eq!(observed.result as u64, 0x80_0000);
        assert_eq!(observed.semantic_host_exits, 0);
    }
}

#[test]
fn shared_kernel_allocator_serves_two_live_cpl0_tasks() {
    let mut program = vec![0x48, 0xb8];
    program.extend_from_slice(&OBSERVE_ALLOCATOR.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x48, 0x89, 0xc7, 0x48, 0xb8]);
    program.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let mut carrier =
        Cpl0Carrier::boot(physical_inventory(), &image(), [&program, &program]).expect("KVM image");
    for task in 0..2 {
        let observed = carrier.observe(task).expect("allocator and observation");
        assert_eq!(observed.result, 1);
        assert_eq!(observed.semantic_host_exits, 0);
    }
}

#[test]
fn shared_kernel_drain_receipt_requires_the_live_root() {
    let program = |root: u64| {
        let mut bytes = vec![0x48, 0xbf]; // mov rdi, user page
        bytes.extend_from_slice(&0x3_0000_u64.to_le_bytes());
        bytes.extend_from_slice(&[0x48, 0xbe]); // mov rsi, requested root
        bytes.extend_from_slice(&root.to_le_bytes());
        bytes.extend_from_slice(&[0x48, 0xb8]);
        bytes.extend_from_slice(&OBSERVE_MMU_DRAIN.to_le_bytes());
        bytes.extend_from_slice(&[0x0f, 0x05, 0x48, 0x89, 0xc7, 0x48, 0xb8]);
        bytes.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
        bytes.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
        bytes
    };
    let good = program(0x80_0000);
    let stale = program(0x70_0000);
    let mut carrier =
        Cpl0Carrier::boot(physical_inventory(), &image(), [&good, &stale]).expect("KVM image");
    assert_eq!(
        carrier.observe(0).expect("live root receipt").result as u64,
        0x80_0000
    );
    assert_eq!(carrier.observe(1).expect("stale root refused").result, -1);
}

#[test]
fn shared_kernel_x86_descriptor_protects_a_user_page() {
    let mut program = vec![0x48, 0xb8];
    program.extend_from_slice(&OBSERVE_DESCRIPTOR_PROTECT.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x48, 0x89, 0xc7, 0x48, 0xb8]);
    program.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let mut carrier =
        Cpl0Carrier::boot(physical_inventory(), &image(), [&program, &program]).expect("KVM image");
    carrier.fixture_bind_descriptor_owner(0).unwrap();
    assert_eq!(
        carrier
            .observe(0)
            .expect("descriptor edit and observation")
            .result,
        1
    );
    let leaf = carrier
        .fixture_user_leaf(0x3_6000)
        .expect("4 KiB user leaf");
    assert_ne!(leaf & 1, 0, "mapping remains present");
    assert_eq!(leaf & 2, 0, "RW is cleared by the shared-kernel edit");
    assert_ne!(leaf & (1 << 63), 0, "NX is set by the shared-kernel edit");
}

#[test]
fn shared_kernel_x86_prepares_then_publishes_a_user_page() {
    let mut program = vec![0x48, 0xb8];
    program.extend_from_slice(&OBSERVE_DESCRIPTOR_PREPARE_PUBLISH.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x48, 0x89, 0xc7, 0x48, 0xb8]);
    program.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let mut carrier =
        Cpl0Carrier::boot(physical_inventory(), &image(), [&program, &program]).expect("KVM image");
    carrier.fixture_bind_descriptor_owner(0).unwrap();
    assert_eq!(
        carrier.observe(0).expect("descriptor publication").result,
        1
    );
    let leaf = carrier.fixture_user_leaf(0x3_2000).expect("new user leaf");
    assert_eq!(leaf & (1 << 9), 0, "prepared state has been cleared");
    assert_ne!(leaf & 1, 0, "leaf is present after publication");
    assert_ne!(leaf & 4, 0, "leaf permits user access");
    assert_eq!(leaf & 0x000f_ffff_ffff_f000, 0x9_0000);
}

#[test]
fn shared_kernel_x86_fault_settles_prepared_grant_in_guest() {
    let mut program = vec![0x48, 0xb8];
    program.extend_from_slice(&OBSERVE_SHARED_PREPARED_FAULT.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x48, 0x89, 0xc7, 0x48, 0xb8]);
    program.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let mut carrier =
        Cpl0Carrier::boot_lifecycle(physical_inventory(), &image(), [&program, &program])
            .expect("KVM image");
    assert_eq!(carrier.observe(0).expect("shared x86 fault path").result, 1);
    let leaf = carrier.fixture_user_leaf(0x3_3000).expect("faulted leaf");
    assert_eq!(leaf & (1 << 9), 0);
    assert_ne!(leaf & 1, 0);
    assert_ne!(leaf & 4, 0);
    assert_eq!(leaf & 0x000f_ffff_ffff_f000, 0x9_1000);
}

#[test]
fn shared_kernel_x86_cow_copies_and_repoints_through_intent() {
    let mut program = vec![0x48, 0xb8];
    program.extend_from_slice(&OBSERVE_SHARED_COW_FAULT.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x48, 0x89, 0xc7, 0x48, 0xb8]);
    program.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let mut carrier =
        Cpl0Carrier::boot_lifecycle(physical_inventory(), &image(), [&program, &program])
            .expect("KVM image");
    assert_eq!(carrier.observe(0).expect("shared x86 COW path").result, 1);
    let leaf = carrier
        .fixture_user_leaf(0x3_4000)
        .expect("repointed user leaf");
    assert_ne!(leaf & 1, 0);
    assert_ne!(leaf & 2, 0, "replacement is writable");
    assert_eq!(leaf & (1 << 10), 0, "COW flag is cleared");
    assert_eq!(leaf & 0x000f_ffff_ffff_f000, 0xd1_5000);
}

/// #2276 P0-3, on a real KVM carrier: the fixture maps a private 2 MiB user
/// page and arms it in place, as owner fork does. Its first write enters the
/// production x86 fault path, whose shared COW owner splits only that page
/// with the grant's one table and copies only the written page.
#[test]
fn shared_kernel_x86_cow_splits_an_armed_large_page_on_first_write() {
    let mut program = vec![0x48, 0xb8];
    program.extend_from_slice(&OBSERVE_SHARED_LARGE_COW_FAULT.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x48, 0x89, 0xc7, 0x48, 0xb8]);
    program.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let mut carrier =
        Cpl0Carrier::boot_lifecycle(physical_inventory(), &image(), [&program, &program])
            .expect("KVM image");
    assert_eq!(
        carrier
            .observe(0)
            .expect("shared x86 large-page COW path")
            .result,
        1
    );
}

#[test]
fn shared_kernel_portal_window_uses_live_upper_direct_root() {
    let mut program = vec![0x48, 0xb8];
    program.extend_from_slice(&OBSERVE_PORTAL_WINDOW.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x48, 0x89, 0xc7, 0x48, 0xb8]);
    program.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let mut carrier =
        Cpl0Carrier::boot(physical_inventory(), &image(), [&program, &program]).expect("KVM image");
    assert_eq!(
        carrier.observe(0).expect("live portal table window").result,
        1
    );
}

#[test]
fn shared_kernel_fork_table_window_checks_each_granted_arena() {
    let mut program = vec![0x48, 0xb8];
    program.extend_from_slice(&OBSERVE_FORK_TABLE_WINDOW.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x48, 0x89, 0xc7, 0x48, 0xb8]);
    program.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let mut carrier =
        Cpl0Carrier::boot(physical_inventory(), &image(), [&program, &program]).expect("KVM image");
    assert_eq!(carrier.observe(0).expect("fork table authority").result, 1);
}

#[test]
fn shared_kernel_retired_page_repoints_without_user_publication() {
    let mut program = vec![0x48, 0xb8];
    program.extend_from_slice(&OBSERVE_RETIRE_REPOINT.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x48, 0x89, 0xc7, 0x48, 0xb8]);
    program.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let mut carrier =
        Cpl0Carrier::boot(physical_inventory(), &image(), [&program, &program]).expect("KVM image");
    carrier.fixture_bind_descriptor_owner(0).unwrap();
    assert_eq!(carrier.observe(0).expect("owner retirement").result, 1);
    let leaf = carrier
        .fixture_user_leaf_raw(0x3_7000)
        .expect("retired leaf");
    assert_eq!(leaf & 0x000f_ffff_ffff_f000, 0xd1_5000);
    assert_eq!(leaf & ((1 << 0) | (1 << 9)), 0, "still inaccessible");
    assert_ne!(leaf & (1 << 8), 0, "retired predecessor preserved");
}

// Observe each task in turn while both lifecycle slots remain live. Registration
// must store even NULL, unmapped and noncanonical heads without accessing them.
fn assert_opaque_registrations(calls: [&[(u64, u64)]; 2]) {
    assert_eq!(calls[0].len(), calls[1].len());
    let a = program(calls[0]);
    let b = program(calls[1]);
    let mut carrier =
        Cpl0Carrier::boot(physical_inventory(), &image(), [&a, &b]).expect("real KVM + CPL0 image");
    let mut heads = [(0, 0); 2];
    let mut entries = [0; 2];
    let mut publications = [0; 2];
    for round in 0..calls[0].len() {
        for (task, task_calls) in calls.iter().enumerate() {
            let (head, len) = task_calls[round];
            let observation = carrier.observe(task).expect("bounded native entry/return");
            if len == 24 {
                heads[task] = (head, 24);
                publications[task] += 1;
            }
            entries[task] += 1;
            assert_eq!(
                observation.result,
                if len == 24 { 0_i64 } else { -22_i64 },
                "full result: task {task}, round {round}, len {len:#x}"
            );
            assert_eq!(
                observation.heads, heads,
                "opaque heads and unchanged sibling: task {task}, round {round}"
            );
            assert_eq!(observation.entries, entries);
            assert_eq!(observation.completions, entries);
            assert_eq!(observation.publications, publications);
            assert_eq!(observation.served, entries[0] + entries[1]);
            assert_eq!(observation.forwarded, 0, "zero semantic forwards per call");
            assert_eq!(
                observation.semantic_host_exits, 0,
                "no host serving scaffold"
            );
            let stack = 0x3_1fe8 + task as u64 * 0x1_0000;
            assert_eq!(observation.captured_stack, stack);
            assert_eq!(observation.returned_stack, stack);
            assert_eq!(observation.preserved_rbx, head);
        }
    }
}

#[test]
fn two_live_tasks_register_full_width_heads_without_dereferencing() {
    // Deliberately share low 32 bits across tasks: truncation destroys their
    // distinct opaque identities. Neither high address is mapped by this image.
    let a = [
        (0x0000_1234_0000_a000, 24),
        (0x8000_1234_0000_a000, 24),
        (0, 24),
        (u64::MAX, 24),
        (0x0000_1234_0000_dead, 23),
    ];
    let b = [
        (0x0000_5678_0000_a000, 24),
        (0x8000_5678_0000_a000, 24),
        (u64::MAX, 24),
        (0, 24),
        (0x8000_5678_0000_beef, 25),
    ];
    assert_opaque_registrations([&a, &b]);
}

#[test]
fn two_live_tasks_reject_length_with_high_bits_preserving_both_heads() {
    // Low heads in the first round isolate RSI truncation from RDI truncation:
    // the negative control reaches a completed call with the wrong result.
    let a = [
        (0, 24),
        (0x8000_1234_0000_dead, 0x1_0000_0018),
        (0x0000_1234_0000_a000, 24),
        (u64::MAX, 0x1_0000_0018),
        (0, 24),
    ];
    let b = [
        (0xb000, 24),
        (0x0000_5678_0000_beef, 0x1_0000_0018),
        (0x8000_5678_0000_a000, 24),
        (0, 0x1_0000_0018),
        (0x0000_5678_0000_a000, 24),
    ];
    assert_opaque_registrations([&a, &b]);
}

#[test]
fn two_live_tasks_serve_robust_lists_without_host_forwards() {
    let a = program(&[(0xa000, 24), (0xa040, 24), (0xdead, 23), (0xdead, 0)]);
    let b = program(&[(0xb000, 24), (0xb040, 24), (0xbeef, 25), (0xbeef, u64::MAX)]);
    let mut carrier =
        Cpl0Carrier::boot(physical_inventory(), &image(), [&a, &b]).expect("real KVM + CPL0 image");
    let mut heads = [(0, 0); 2];
    let mut entries = [0; 2];
    let mut publications = [0; 2];
    let mut forwards = 0;
    let mut host_exits = 0;
    let mut served = 0;
    for round in 0..4 {
        for task in 0..2 {
            let observation = carrier.observe(task).expect("bounded native entry/return");
            if round < 2 {
                heads[task] = (if task == 0 { 0xa000 } else { 0xb000 } + round * 0x40, 24);
                publications[task] += 1;
            }
            entries[task] += 1;
            assert_eq!(observation.result, if round < 2 { 0 } else { -22 });
            assert_eq!(
                observation.heads, heads,
                "both stored heads after success/error"
            );
            assert_eq!(observation.entries, entries);
            assert_eq!(observation.completions, entries);
            assert_eq!(observation.publications, publications);
            let stack = 0x3_1fe8 + task as u64 * 0x1_0000;
            assert_eq!(observation.captured_stack, stack);
            assert_eq!(observation.returned_stack, stack);
            assert_eq!(
                observation.preserved_rbx,
                match (round, task) {
                    (0..2, 0) => 0xa000 + round * 0x40,
                    (0..2, _) => 0xb000 + round * 0x40,
                    (_, 0) => 0xdead,
                    _ => 0xbeef,
                }
            );
            forwards = observation.forwarded;
            host_exits = observation.semantic_host_exits;
            served = observation.served;
        }
    }
    // Inspect every result/head first: red must be a structural serving defect,
    // not a missing symbol, broken boot, wrong return or unexecuted fixture.
    assert_eq!(forwards, 0, "semantic host forwards must be zero");
    assert_eq!(host_exits, 0, "no host serving scaffold");
    assert_eq!(served, 8, "one common completion per success/error");
}

#[test]
fn x4_linux_common_entry() {
    use carrick_el1_abi::{
        EntryMmKey, EntryTaskKey, EntryThreadGeneration, ExecutionBinding, SnapshotGeneration,
    };
    for scale in [1_u64, 2, 8] {
        let calls: [Vec<(u64, u64)>; 2] = core::array::from_fn(|task| {
            (0..2 * scale)
                .map(|round| {
                    (
                        0x0000_1234_0000_a000 + task as u64 * 0x1000 + round * 0x40,
                        if round % 2 == 0 { 24 } else { 0x1_0000_0018 },
                    )
                })
                .collect()
        });
        let a = program(&calls[0]);
        let b = program(&calls[1]);
        let mut carrier = Cpl0Carrier::boot(physical_inventory(), &image(), [&a, &b])
            .expect("X4 real KVM carrier");
        let bindings = core::array::from_fn::<_, 2, _>(|task| ExecutionBinding {
            task: EntryTaskKey::from_raw(41),
            generation: SnapshotGeneration::from_raw(100 + task as u64),
            mm: EntryMmKey::from_raw(77 + task as u64),
            thread_generation: EntryThreadGeneration::from_raw(101 + task as u64),
        });
        for (task, binding) in bindings.into_iter().enumerate() {
            let birth_serial =
                carrick_sched_core::process::TaskSerial::from_raw_u64(11 + task as u64).unwrap();
            carrier
                .bind_execution(task, birth_serial, binding, 5)
                .unwrap();
        }
        let mut heads = [(0, 0); 2];
        let mut entries = [0; 2];
        let mut publications = [0; 2];
        for round in 0..2 * scale {
            for task in 0..2 {
                carrier.inject_boundary_kicks(task).unwrap();
                let observed = carrier
                    .observe(task)
                    .expect("X4 bounded entry and native return");
                entries[task] += 1;
                if round % 2 == 0 {
                    heads[task] = (calls[task][round as usize].0, 24);
                    publications[task] += 1;
                }
                assert_eq!(observed.result, if round % 2 == 0 { 0 } else { -22 });
                assert_eq!(observed.heads, heads);
                assert_eq!(observed.entries, entries);
                assert_eq!(
                    observed.completions, entries,
                    "one shared completion per native syscall"
                );
                assert_eq!(observed.publications, publications);
                assert_eq!(observed.served, entries[0] + entries[1]);
                assert_eq!(observed.forwarded, 0);
                assert_eq!(observed.semantic_host_exits, 0, "no host Linux serving");
                assert_eq!(observed.kicks, 2 * (entries[0] + entries[1]));
                // Entry work is published by shared dispatch before the
                // return kick requests a second, separately recorded exit.
                assert_eq!(observed.work_exits, 2 * (entries[0] + entries[1]));
                assert_eq!(observed.captured_stack, 0x3_1fe8 + task as u64 * 0x1_0000);
                assert_eq!(observed.returned_stack, observed.captured_stack);
                assert_eq!(observed.preserved_rbx, calls[task][round as usize].0);
                assert_eq!(carrier.entry_state().bindings, bindings);
            }
        }
    }
    // Native numbers are not canonical ARM ordinals. Refusals never call a
    // family or receive a synthetic host result; they return -ENOSYS from CPL0
    // and bump the refusal counter. getpid(39) will be served in CPL0 later by
    // the x86 process lane. Inspect the stopped owner.
    let binding = ExecutionBinding {
        task: EntryTaskKey::from_raw(41),
        generation: SnapshotGeneration::from_raw(100),
        mm: EntryMmKey::from_raw(77),
        thread_generation: EntryThreadGeneration::from_raw(101),
    };
    for native in [39_u32, 99, 273] {
        let mut code = program(&[(0xdead, 24)]);
        let needle = [0xb8, 0x11, 0x01, 0, 0, 0x0f, 0x05];
        let offset = code
            .windows(needle.len())
            .position(|bytes| bytes == needle)
            .unwrap();
        code[offset + 1..offset + 5].copy_from_slice(&native.to_le_bytes());
        let peer = program(&[(0xbeef, 24)]);
        let mut carrier =
            Cpl0Carrier::boot(physical_inventory(), &image(), [&code, &peer]).unwrap();
        let birth_serial = carrick_sched_core::process::TaskSerial::from_raw_u64(11).unwrap();
        carrier.bind_execution(0, birth_serial, binding, 5).unwrap();
        if native == 273 {
            carrier.unload_execution(0).unwrap();
            let err = carrier
                .observe(0)
                .expect_err("unloaded execution must fail closed");
            assert!(err.to_string().contains("CPL0 fatal exit"), "{err}");
            let stopped = carrier.entry_state();
            assert_eq!(stopped.entries, [1, 0]);
            assert_eq!(stopped.publications, [0, 0]);
            assert_eq!(stopped.completions, [1, 0]);
            assert_eq!(stopped.heads, [(0, 0); 2]);
            assert_eq!(stopped.served, 0);
            assert_eq!(stopped.host_forwards, 0);
            assert_eq!(carrier.refusal_count(carrick_abi::NativeNr(273)), 1);
            continue;
        }
        let observed = carrier
            .observe(0)
            .expect("refusal returns -ENOSYS to guest");
        assert_eq!(observed.result, -38);
        let stopped = carrier.entry_state();
        assert_eq!(stopped.entries, [1, 0]);
        assert_eq!(stopped.publications, [0, 0]);
        assert_eq!(stopped.completions, [1, 0]);
        assert_eq!(stopped.heads, [(0, 0); 2]);
        assert_eq!(stopped.served, 0);
        assert_eq!(
            stopped.host_forwards, 0,
            "refusal is served directly in CPL0 with ENOSYS, no host forward"
        );
        assert_eq!(
            carrier.refusal_count(carrick_abi::NativeNr(native as u64)),
            1
        );
    }
}

#[test]
fn entry_and_return_kicks_never_republish_or_recomplete() {
    let a = program(&[(0xa000, 24), (0xdead, 23)]);
    let b = program(&[(0xb000, 24), (0xbeef, 25)]);
    let mut carrier = Cpl0Carrier::boot(physical_inventory(), &image(), [&a, &b]).unwrap();
    let mut heads = [(0, 0); 2];
    let mut entries = [0; 2];
    let mut publications = [0; 2];
    let mut forwards = 0;
    for round in 0..2 {
        for task in 0..2 {
            carrier.inject_boundary_kicks(task).unwrap();
            let observation = carrier.observe(task).unwrap();
            if round == 0 {
                heads[task] = (if task == 0 { 0xa000 } else { 0xb000 }, 24);
                publications[task] += 1;
            }
            entries[task] += 1;
            assert_eq!(observation.result, if round == 0 { 0 } else { -22 });
            assert_eq!(observation.heads, heads);
            assert_eq!(observation.entries, entries);
            assert_eq!(observation.completions, entries);
            assert_eq!(observation.publications, publications);
            assert_eq!(
                observation.captured_stack,
                0x3_1fe8 + task as u64 * 0x1_0000
            );
            assert_eq!(observation.returned_stack, observation.captured_stack);
            assert_eq!(observation.kicks, (entries[0] + entries[1]) * 2);
            assert_eq!(observation.work_exits, 2 * (entries[0] + entries[1]));
            forwards = observation.forwarded + observation.semantic_host_exits;
        }
    }
    let observation_count = entries[0] + entries[1];
    assert_eq!(observation_count, 4);
    assert_eq!(forwards, 0, "kicks cannot forward a served call");
}

#[test]
fn forwarded_call_completes_before_pending_kick_work_exit() {
    let mut code = program(&[(0xdead, 24)]);
    let native_robust_list = [0xb8, 0x11, 0x01, 0, 0, 0x0f, 0x05];
    let offset = code
        .windows(native_robust_list.len())
        .position(|bytes| bytes == native_robust_list)
        .expect("native syscall in fixture");
    code[offset + 1..offset + 5].copy_from_slice(&8_u32.to_le_bytes()); // lseek forwards
    let peer = program(&[(0xbeef, 24)]);
    let mut carrier =
        Cpl0Carrier::boot(physical_inventory(), &image(), [&code, &peer]).expect("real KVM image");
    carrier
        .inject_boundary_kicks(0)
        .expect("entry and return kicks");
    let observed = carrier
        .observe_with_forward(0, |frame| {
            frame.rax = 4321;
            Ok(())
        })
        .expect("forward, completion, and pending work exit");
    assert_eq!(observed.result, 4321);
    assert_eq!(carrier.entry_state().host_forwards, 1);
    assert_eq!(observed.kicks, 2);
    assert_eq!(observed.work_exits, 1);
    assert_eq!(observed.completions, [1, 0]);
}

#[test]
fn x1_boot_shared_substrate() {
    let p = program(&[(0xa000, 24), (0xdead, 23)]);
    let dummy = &[0x0f, 0x0b];
    let mut carrier = Cpl0Carrier::boot(physical_inventory(), &image(), [&p, dummy])
        .expect("real KVM + CPL0 image");

    // Shared substrate ZoneTables and AddressSpaces claims
    let layout = std::alloc::Layout::new::<ZoneTables<ParkedContextWords>>();
    let zone = unsafe {
        let ptr = std::alloc::alloc_zeroed(layout).cast::<ZoneTables<ParkedContextWords>>();
        assert!(!ptr.is_null());
        Box::from_raw(ptr)
    };
    let slot = SlotId::new(0);
    zone.drive(slot, 1, &carrick_sched_core::OwedPasses::new());
    zone.publish_slot_with_affinity(
        slot,
        11,
        Some(0),
        carrick_sched_core::AffinitySource::UNBOUND,
        &carrick_sched_core::OwedPasses::new(),
    );
    zone.enter_guest(slot);

    let mm = 11u64;
    let root = RootGpa::page_aligned(FrameGpa::new(0x80_0000)).unwrap();
    let space = zone
        .spaces
        .publish_closed(mm, root.address().raw(), 0)
        .unwrap();
    zone.spaces.open(space);

    let record = zone
        .alloc_record(ThreadIdentity {
            mm,
            tid: 41,
            serial: 101,
            generation: 5,
            ..Default::default()
        })
        .unwrap();
    let address = AddressContext {
        root,
        mm: MmGeneration::new(NonZeroU64::new(mm).unwrap()),
        generation: ContextGeneration::new(NonZeroU64::new(1).unwrap()),
    };
    let native = NativeContext {
        frame: InterruptFrame {
            gpr: [0; 15],
            rip: carrick_vmm_kvm::cpl0_boot::USER_CODE,
            cs: 0x23,
            flags: 0x202,
            rsp: 0x3_1ff0,
            ss: 0x1b,
        },
        address,
        fs_base: 0x1000,
        gs_base: 0x2000,
        xsave: XsaveArea::ZERO,
    };
    // SAFETY: this new record remains host-owned until requeue.
    unsafe {
        *zone.record(record).ctx_mut() =
            park_native_context(&native, carrick_sched_core::SavedSyscallPc::AfterSyscall)
    };
    assert!(
        zone.requeue_preempted(slot, record, &carrick_sched_core::OwedPasses::new())
            .is_queued()
    );
    let on_cpu = zone
        .switch_in(slot, &carrick_sched_core::OwedPasses::new())
        .unwrap();
    assert_eq!(on_cpu, record);

    let binding = ContextBinding {
        record: zone.record_ref(record),
        address,
    };

    // 1. Admit context under shared ZoneTables and AddressSpaces claims
    assert!(admit_context(&zone, slot, &binding));
    assert_eq!(zone.installed_space(slot), mm);

    // 2. Execute CPL3 bytes and verify shared robust-list serving
    // Call 1: valid length 24
    let obs1 = carrier.observe(0).expect("bounded native entry/return");
    assert_eq!(obs1.result, 0, "set_robust_list(24) should return 0");
    assert_eq!(obs1.heads[0], (0xa000, 24));
    assert_eq!(obs1.forwarded, 0);
    assert_eq!(obs1.semantic_host_exits, 0);

    // Call 2: invalid length 23
    let obs2 = carrier.observe(0).expect("bounded native entry/return");
    assert_eq!(
        obs2.result, -22,
        "set_robust_list(23) should return -EINVAL (-22)"
    );
    assert_eq!(obs2.heads[0], (0xa000, 24), "previous head preserved");

    // 3. Preserve native context / TLS / XSAVE
    assert_eq!(obs1.captured_stack, 0x3_1fe8);
    assert_eq!(obs1.returned_stack, 0x3_1fe8);
    assert_eq!(obs1.preserved_rbx, 0xa000);
    assert_eq!(obs2.preserved_rbx, 0xdead);
    // SAFETY: test fixture uniquely owns the zone table and no guest CPU is running.
    let words = unsafe { *zone.record(record).ctx_mut() };
    let restored = restore_native_context(words, binding.address).expect("restored native context");
    assert_eq!(restored.fs_base, 0x1000);
    assert_eq!(restored.gs_base, 0x2000);

    // 4. Reject recycled record / root identity (zone-record reuse/admission error detection)
    // Recycled record incarnation defect
    let mut stale = ContextBinding {
        record: binding.record,
        address: binding.address,
    };
    stale.record.incarnation += 1;
    assert!(
        !admit_context(&zone, slot, &stale),
        "stale incarnation must be rejected"
    );

    // Wrong root identity defect
    let mut wrong_root = ContextBinding {
        record: binding.record,
        address: binding.address,
    };
    wrong_root.address.root = RootGpa::page_aligned(FrameGpa::new(0x70_0000)).unwrap();
    assert!(
        !admit_context(&zone, slot, &wrong_root),
        "mismatched root must be rejected"
    );
    assert_eq!(zone.installed_space(slot), 0, "refusal vacates occupancy");

    // Wrong MM identity defect
    let mut wrong_mm = ContextBinding {
        record: binding.record,
        address: binding.address,
    };
    wrong_mm.address.mm = MmGeneration::new(NonZeroU64::new(99).unwrap());
    assert!(
        !admit_context(&zone, slot, &wrong_mm),
        "wrong MM must be rejected"
    );

    // Re-admitting with valid binding restores space
    assert!(admit_context(&zone, slot, &binding));
    assert_eq!(zone.installed_space(slot), mm);

    // Closed space defect
    zone.release_space(slot);
    zone.spaces.close(space);
    assert!(
        !admit_context(&zone, slot, &binding),
        "closed space must be rejected"
    );
}

fn transport_program(op: u64) -> Vec<u8> {
    const TRANSPORT_WITNESS: u64 = 0xffff_ffff_ffff_ff20;
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&[0x48, 0xbf]); // mov rdi, op
    bytes.extend_from_slice(&op.to_le_bytes());
    bytes.extend_from_slice(&[0x48, 0xb8]); // mov rax, TRANSPORT_WITNESS
    bytes.extend_from_slice(&TRANSPORT_WITNESS.to_le_bytes());
    bytes.extend_from_slice(&[0x0f, 0x05]); // syscall into shared kernel witness
    bytes.extend_from_slice(&[0x48, 0x89, 0xc7, 0x48, 0xb8]); // mov rdi, rax; mov rax, OBSERVE_NATIVE
    bytes.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
    bytes.extend_from_slice(&[0x0f, 0x05]);
    bytes.extend_from_slice(&[0x0f, 0x0b]);
    bytes
}

#[test]
fn shared_kernel_transport_yield_and_fatal() {
    let yield_prog = transport_program(0);
    let fatal_prog = transport_program(1);
    let mut carrier = Cpl0Carrier::boot(physical_inventory(), &image(), [&yield_prog, &fatal_prog])
        .expect("real KVM + CPL0 image");
    let obs = carrier.observe(0).expect("yield should resume and succeed");
    assert_eq!(obs.result, 0);
    assert_eq!(obs.host_yields, 1);
    let fatal_err = carrier.observe(1).expect_err("fatal must exit with error");
    assert!(
        fatal_err.to_string().contains("CPL0 fatal exit"),
        "expected fatal exit, got {fatal_err}"
    );
}

/// A ring panic must end the run with the panic's source location and
/// message, not leave its CPU halted for the host to wait on (#1156).
#[test]
fn ring_panic_reaches_the_host_with_its_location_and_message() {
    let panic_prog = transport_program(2);
    let peer_prog = transport_program(0);
    let mut carrier = Cpl0Carrier::boot(physical_inventory(), &image(), [&panic_prog, &peer_prog])
        .expect("real KVM + CPL0 image");
    let error = carrier
        .observe(0)
        .expect_err("a ring panic must end the run")
        .to_string();
    assert!(
        error.contains("CPL0 kernel panic at src/isa/x86/transport.rs:")
            && error.contains(": transport witness panic 2"),
        "expected the panic's location and message, got {error}"
    );
    // The host walks the panicking CPU's kernel stack: every reported return
    // address lies in the supervisor image, and the chain reaches past the
    // panic machinery into the ring's callers.
    let (_, backtrace) = error
        .split_once("; ring return addresses:")
        .expect("a ring panic reports its callers");
    let returns: Vec<u64> = backtrace
        .split_whitespace()
        .map(|address| {
            u64::from_str_radix(address.trim_start_matches("0x"), 16)
                .expect("a hexadecimal return address")
        })
        .collect();
    assert!(
        returns.len() >= 3
            && returns
                .iter()
                .all(|address| *address >= 0xffff_ffff_8000_0000),
        "expected supervisor return addresses, got {error}"
    );
}

/// A carrier invariant refusal (`fatal_boot`, about a hundred raising sites)
/// must name its raising site and its callers, not only a halted CPU (#2853).
#[test]
fn carrier_fatal_reaches_the_host_with_its_raising_site() {
    let fatal_prog = transport_program(3);
    let peer_prog = transport_program(0);
    let mut carrier = Cpl0Carrier::boot(physical_inventory(), &image(), [&fatal_prog, &peer_prog])
        .expect("real KVM + CPL0 image");
    let error = carrier
        .observe(0)
        .expect_err("a carrier fatal must end the run")
        .to_string();
    assert!(
        error.contains("CPL0 fatal exit at src/isa/x86/transport.rs:")
            && error.contains(": fatal_boot; ring return addresses: 0x"),
        "expected the raising site and its callers, got {error}"
    );
}

fn context_program() -> Vec<u8> {
    const CONTEXT_WITNESS: u64 = 0xffff_ffff_ffff_ff30;
    let mut bytes = Vec::new();
    for op in [0_u64, 1_u64] {
        bytes.extend_from_slice(&[0x48, 0xbf]); // mov rdi, op
        bytes.extend_from_slice(&op.to_le_bytes());
        bytes.extend_from_slice(&[0x48, 0xb8]); // mov rax, CONTEXT_WITNESS
        bytes.extend_from_slice(&CONTEXT_WITNESS.to_le_bytes());
        bytes.extend_from_slice(&[0x0f, 0x05]); // syscall into shared kernel witness
        bytes.extend_from_slice(&[0x48, 0x89, 0xc7, 0x48, 0xb8]); // mov rdi, rax; mov rax, OBSERVE_NATIVE
        bytes.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
        bytes.extend_from_slice(&[0x0f, 0x05]);
    }
    bytes.extend_from_slice(&[0x0f, 0x0b]);
    bytes
}

#[test]
fn shared_kernel_context_stack_slot_and_thread_cpu() {
    let p0 = context_program();
    let p1 = context_program();
    let mut carrier = Cpl0Carrier::boot(physical_inventory(), &image(), [&p0, &p1])
        .expect("real KVM + CPL0 image");
    for task in 0..2 {
        let obs_stack = carrier.observe(task).expect("stack slot observation");
        assert_eq!(obs_stack.result, task as i64, "stack slot for task {task}");
        let obs_cpu = carrier.observe(task).expect("thread cpu observation");
        assert_eq!(obs_cpu.result, task as i64, "thread cpu for task {task}");
    }
}

fn interrupt_program() -> Vec<u8> {
    const INTERRUPT_WITNESS: u64 = 0xffff_ffff_ffff_ff40;
    let mut bytes = Vec::new();
    for (op, arg) in [
        (0_u64, 0_u64),       // frequency
        (1_u64, 0_u64),       // arm_timer(None)
        (1_u64, 100_000_u64), // arm_timer(Some(100_000))
        (3_u64, 0_u64),       // ack_interrupt (no interrupt pending => 0)
        (2_u64, 1_u64),       // send_wake to CPU 1 => 0
        (2_u64, 2_u64),       // no published CPU slot 2: refuse wake
    ] {
        bytes.extend_from_slice(&[0x48, 0xbe]); // mov rsi, arg
        bytes.extend_from_slice(&arg.to_le_bytes());
        bytes.extend_from_slice(&[0x48, 0xbf]); // mov rdi, op
        bytes.extend_from_slice(&op.to_le_bytes());
        bytes.extend_from_slice(&[0x48, 0xb8]); // mov rax, INTERRUPT_WITNESS
        bytes.extend_from_slice(&INTERRUPT_WITNESS.to_le_bytes());
        bytes.extend_from_slice(&[0x0f, 0x05]); // syscall into shared kernel witness
        bytes.extend_from_slice(&[0x48, 0x89, 0xc7, 0x48, 0xb8]); // mov rdi, rax; mov rax, OBSERVE_NATIVE
        bytes.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
        bytes.extend_from_slice(&[0x0f, 0x05]);
    }
    bytes.extend_from_slice(&[0x0f, 0x0b]); // ud2
    bytes
}

#[test]
fn shared_kernel_interrupt_leaves() {
    let p0 = interrupt_program();
    let p1 = interrupt_program();
    let mut carrier = Cpl0Carrier::boot_with_interrupts(physical_inventory(), &image(), [&p0, &p1])
        .expect("real KVM + CPL0 image with interrupts");
    let obs_freq = carrier.observe(0).expect("frequency observation");
    assert!(obs_freq.result > 0, "frequency must be non-zero");
    let obs_disarm = carrier.observe(0).expect("disarm timer observation");
    assert_eq!(obs_disarm.result, 0, "disarm timer succeeded");
    let obs_arm = carrier.observe(0).expect("arm timer observation");
    assert_eq!(obs_arm.result, 0, "arm timer succeeded");
    if carrier.has_tsc_deadline(0).expect("installed CPUID") {
        assert_eq!(
            carrier
                .lapic_register(0, 0x320)
                .expect("stopped local timer")
                & (3 << 17),
            1 << 18,
            "TSC deadline mode must use absolute TSC units"
        );
    } else {
        assert_eq!(
            carrier
                .lapic_register(0, 0x3e0)
                .expect("stopped timer divider")
                & 0b1111,
            0b1011,
            "calibrated APIC timer uses the measured undivided rate"
        );
    }
    let obs_ack = carrier.observe(0).expect("ack interrupt observation");
    assert_eq!(obs_ack.result, 0, "no pending interrupt acked");
    let obs_wake = carrier.observe(0).expect("send wake observation");
    assert_eq!(obs_wake.result, 0, "send wake to CPU 1 succeeded");
    let obs_unknown = carrier.observe(0).expect("unknown-slot wake observation");
    assert_eq!(obs_unknown.result, -1, "unknown CPU slot must be refused");
}

/// #3911: once `X86Backend::arm_timer` enables TSC-deadline mode on a vCPU,
/// subsequent arm/disarm calls must only write `IA32_TSC_DEADLINE` (MSR 0x6e0)
/// and never touch xAPIC MMIO `0x320` (`LVT_TIMER`). Writing `0x320` on every
/// slice arm forced an xAPIC MMIO emulation / `pf_mmio_spte_created` exit per
/// context switch under load, pushing `host_stage2_faults` (`pf_taken`) over
/// `1024` on `first_touch_of_large_windows`.
#[test]
fn tsc_deadline_rearm_touches_no_xapic_mmio_after_init() {
    const INTERRUPT_WITNESS: u64 = 0xffff_ffff_ffff_ff40;
    const ROUNDS: usize = 128;
    let mut bytes = Vec::new();
    let emit_arm = |out: &mut Vec<u8>, deadline: u64| {
        out.extend_from_slice(&[0x48, 0xbe]); // mov rsi, deadline
        out.extend_from_slice(&deadline.to_le_bytes());
        out.extend_from_slice(&[0x48, 0xbf]); // mov rdi, 1 (arm_timer)
        out.extend_from_slice(&1_u64.to_le_bytes());
        out.extend_from_slice(&[0x48, 0xb8]); // mov rax, INTERRUPT_WITNESS
        out.extend_from_slice(&INTERRUPT_WITNESS.to_le_bytes());
        out.extend_from_slice(&[0x0f, 0x05]); // syscall
    };
    let emit_observe = |out: &mut Vec<u8>| {
        out.extend_from_slice(&[0x48, 0x89, 0xc7, 0x48, 0xb8]); // mov rdi, rax; mov rax, OBSERVE_NATIVE
        out.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
        out.extend_from_slice(&[0x0f, 0x05]); // syscall
    };
    // First arm initializes APIC + programs LVT_TIMER once.
    emit_arm(&mut bytes, 0);
    emit_observe(&mut bytes);
    // 128 arm/disarm pairs must emit zero xAPIC MMIO writes in TSC-deadline mode.
    // `rbx` is callee-saved across `syscall`; count down from ROUNDS to 0.
    bytes.extend_from_slice(&[0x48, 0xc7, 0xc3]); // mov rbx, ROUNDS (imm32)
    bytes.extend_from_slice(&(ROUNDS as u32).to_le_bytes());
    let loop_start = bytes.len();
    bytes.extend_from_slice(&[0x48, 0xbe]); // mov rsi, 0x0000_7fff_0000_0000
    bytes.extend_from_slice(&0x0000_7fff_0000_0000_u64.to_le_bytes());
    bytes.extend_from_slice(&[0x48, 0x09, 0xde]); // or rsi, rbx (distinct deadline per round)
    bytes.extend_from_slice(&[0x48, 0xbf]); // mov rdi, 1 (arm_timer)
    bytes.extend_from_slice(&1_u64.to_le_bytes());
    bytes.extend_from_slice(&[0x48, 0xb8]); // mov rax, INTERRUPT_WITNESS
    bytes.extend_from_slice(&INTERRUPT_WITNESS.to_le_bytes());
    bytes.extend_from_slice(&[0x0f, 0x05]); // syscall
    emit_arm(&mut bytes, 0);
    bytes.extend_from_slice(&[0x48, 0xff, 0xcb]); // dec rbx
    let rel = (loop_start as isize) - ((bytes.len() + 2) as isize);
    bytes.extend_from_slice(&[0x75, i8::try_from(rel).expect("short loop") as u8]); // jnz loop_start
    emit_observe(&mut bytes);
    bytes.extend_from_slice(&[0x0f, 0x0b]); // ud2

    let idle = [0x0f, 0x0b];
    let mut carrier =
        Cpl0Carrier::boot_with_interrupts(physical_inventory(), &image(), [&bytes[..], &idle[..]])
            .expect("real KVM + CPL0 image with interrupts");
    let stats = carrier.kernel_stats().expect("KVM kernel stats");
    let init = carrier.observe(0).expect("initial arm_timer observation");
    assert_eq!(init.result, 0, "initial arm_timer succeeded");
    if !carrier.has_tsc_deadline(0).expect("installed CPUID") {
        return;
    }
    assert_eq!(
        carrier.tsc_deadline_arms(),
        0,
        "initial arm_timer(None) disarm must not count as a TSC-deadline arm"
    );
    let emulations_before = stats
        .totals()
        .expect("stats before loop")
        .get("insn_emulation")
        .expect("KVM insn_emulation counter");
    let done = carrier.observe(0).expect("loop completion observation");
    assert_eq!(done.result, 0, "final disarm succeeded");
    assert_eq!(
        carrier.tsc_deadline_arms(),
        ROUNDS as u64,
        "each non-zero IA32_TSC_DEADLINE arm increments tsc_deadline_arms once, disarms do not"
    );
    let emulations_after = stats
        .totals()
        .expect("stats after loop")
        .get("insn_emulation")
        .expect("KVM insn_emulation counter");
    let delta = emulations_after.saturating_sub(emulations_before);
    assert!(
        delta < 16,
        "{ROUNDS} TSC-deadline arm/disarm pairs must not write xAPIC MMIO 0x320 \
         (insn_emulation delta={delta}, before={emulations_before}, after={emulations_after})"
    );
    assert_eq!(
        carrier
            .lapic_register(0, 0x320)
            .expect("LVT_TIMER after loop")
            & (3 << 17),
        1 << 18,
        "LVT_TIMER stays in TSC-deadline mode"
    );
}

/// #4250 / #3642: once `IA32_TSC_DEADLINE` is already disarmed (either right
/// after `enable_tsc_deadline` or after a disarming `arm_timer(None)`),
/// repeated `arm_timer(None)` calls must skip `wrmsr 0x6e0 = 0` instead of
/// taking an intercepted MSR exit on every scheduler pass.
#[test]
fn tsc_deadline_repeated_disarms_skip_redundant_msr_writes() {
    const INTERRUPT_WITNESS: u64 = 0xffff_ffff_ffff_ff40;
    const ROUNDS: usize = 128;
    let mut bytes = Vec::new();
    let emit_arm = |out: &mut Vec<u8>, deadline: u64| {
        out.extend_from_slice(&[0x48, 0xbe]); // mov rsi, deadline
        out.extend_from_slice(&deadline.to_le_bytes());
        out.extend_from_slice(&[0x48, 0xbf]); // mov rdi, 1 (arm_timer)
        out.extend_from_slice(&1_u64.to_le_bytes());
        out.extend_from_slice(&[0x48, 0xb8]); // mov rax, INTERRUPT_WITNESS
        out.extend_from_slice(&INTERRUPT_WITNESS.to_le_bytes());
        out.extend_from_slice(&[0x0f, 0x05]); // syscall
    };
    let emit_observe = |out: &mut Vec<u8>| {
        out.extend_from_slice(&[0x48, 0x89, 0xc7, 0x48, 0xb8]); // mov rdi, rax; mov rax, OBSERVE_NATIVE
        out.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
        out.extend_from_slice(&[0x0f, 0x05]); // syscall
    };
    // Initialize TSC-deadline mode, arm once, disarm once.
    emit_arm(&mut bytes, 0x0000_7fff_0000_0001);
    emit_arm(&mut bytes, 0);
    emit_observe(&mut bytes);
    // Repeat `arm_timer(None)` ROUNDS times while already disarmed.
    bytes.extend_from_slice(&[0x48, 0xc7, 0xc3]); // mov rbx, ROUNDS (imm32)
    bytes.extend_from_slice(&(ROUNDS as u32).to_le_bytes());
    let loop_start = bytes.len();
    emit_arm(&mut bytes, 0);
    bytes.extend_from_slice(&[0x48, 0xff, 0xcb]); // dec rbx
    let rel = (loop_start as isize) - ((bytes.len() + 2) as isize);
    bytes.extend_from_slice(&[0x75, i8::try_from(rel).expect("short loop") as u8]);
    emit_observe(&mut bytes);
    bytes.extend_from_slice(&[0x0f, 0x0b]); // ud2

    let idle = [0x0f, 0x0b];
    let mut carrier =
        Cpl0Carrier::boot_with_interrupts(physical_inventory(), &image(), [&bytes[..], &idle[..]])
            .expect("real KVM + CPL0 image with interrupts");
    let stats = carrier.kernel_stats().expect("KVM kernel stats");
    let init = carrier.observe(0).expect("initial disarm observation");
    assert_eq!(init.result, 0);
    if !carrier.has_tsc_deadline(0).expect("installed CPUID") {
        return;
    }
    let exits_before = stats
        .totals()
        .expect("stats before loop")
        .get("exits")
        .expect("KVM exits counter");
    let done = carrier.observe(0).expect("loop completion observation");
    assert_eq!(done.result, 0);
    let exits_after = stats
        .totals()
        .expect("stats after loop")
        .get("exits")
        .expect("KVM exits counter");
    let delta = exits_after.saturating_sub(exits_before);
    // Only the loop's own observe syscall exit (no MSR exits) should occur;
    // writing `wrmsr 0x6e0 = 0` on every disarm adds ROUNDS (128) exits.
    assert!(
        delta < 32,
        "{ROUNDS} redundant arm_timer(None) calls must not emit wrmsr 0x6e0 exits \
         (exits delta={delta}, before={exits_before}, after={exits_after})"
    );
}

#[test]
fn shared_kernel_frequency_uses_published_kvm_binding() {
    const INTERRUPT_WITNESS: u64 = 0xffff_ffff_ffff_ff40;
    const PUBLISHED_HZ: u64 = 1_234_567_890;
    let mut program = vec![0x48, 0xbf]; // mov rdi, frequency operation
    program.extend_from_slice(&0_u64.to_le_bytes());
    program.extend_from_slice(&[0x48, 0xb8]); // mov rax, interrupt witness
    program.extend_from_slice(&INTERRUPT_WITNESS.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x48, 0x89, 0xc7, 0x48, 0xb8]);
    program.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let mut carrier =
        Cpl0Carrier::boot_with_interrupts(physical_inventory(), &image(), [&program, &program])
            .expect("real KVM + CPL0 image with interrupts");
    carrier
        .fixture_publish_tsc_hz(0, PUBLISHED_HZ)
        .expect("published CPU binding");
    carrier
        .fixture_publish_cpuid_tsc_hz(0, 2_000_000_000)
        .expect("distinct architectural CPUID clock");
    assert_eq!(
        carrier.observe(0).expect("shared kernel frequency").result,
        PUBLISHED_HZ as i64,
        "the exact carrier-published KVM binding is authoritative"
    );
}

#[test]
fn shared_kernel_peer_apic_queues_wake_for_runnable_cpu() {
    const INTERRUPT_WITNESS: u64 = 0xffff_ffff_ffff_ff40;
    let mut sender = vec![0x48, 0xbe]; // mov rsi, target scheduler slot
    sender.extend_from_slice(&1_u64.to_le_bytes());
    sender.extend_from_slice(&[0x48, 0xbf]); // mov rdi, send-wake witness operation
    sender.extend_from_slice(&2_u64.to_le_bytes());
    sender.extend_from_slice(&[0x48, 0xb8]);
    sender.extend_from_slice(&INTERRUPT_WITNESS.to_le_bytes());
    sender.extend_from_slice(&[0x0f, 0x05, 0x48, 0x89, 0xc7, 0x48, 0xb8]);
    sender.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
    sender.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let receiver = program(&[(0xaced, 24), (0xbeef, 24)]);
    let mut carrier =
        Cpl0Carrier::boot_with_interrupts(physical_inventory(), &image(), [&sender, &receiver])
            .expect("two real KVM CPUs and shared CPL0 kernel");
    assert_eq!(
        carrier.observe(1).expect("peer baseline completion").result,
        0
    );
    assert_eq!(carrier.observe(0).expect("sender completion").result, 0);
    assert_ne!(
        carrier.lapic_register(1, 0x270).expect("peer IRR") & (1 << 1),
        0,
        "the peer APIC must queue the native wake vector: sender ICR low={:#x} high={:#x}, peer ISR={:#x}, peer SVR={:#x}",
        carrier.lapic_register(0, 0x300).expect("sender ICR low"),
        carrier.lapic_register(0, 0x310).expect("sender ICR high"),
        carrier.lapic_register(1, 0x170).expect("peer ISR"),
        carrier.lapic_register(1, 0xf0).expect("peer SVR")
    );
    assert_eq!(
        carrier
            .observe(1)
            .expect("peer must run after reschedule IPI")
            .result,
        0
    );
}

#[test]
fn stopped_cpl3_cpu_receives_a_queued_host_kick() {
    let mut program = vec![0x31, 0xff, 0x48, 0xb8]; // zero result; mov rax, OBSERVE_NATIVE
    program.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05]); // first syscall stops on CONTROL_PORT
    program.extend_from_slice(&[
        0xc6, 0x04, 0x25, 0x00, 0x00, 0x04, 0x00, 0x01, // mov byte [0x40000], 1
        0x48, 0x8b, 0x04, 0x25, 0x00, 0x00, 0x04, 0x00, // mov rax, [0x40000]
        0xeb, 0xf6, // jmp to the load
    ]);
    let load_rip = carrick_vmm_kvm::cpl0_boot::USER_CODE + 0x1000 + program.len() as u64 - 10;
    let mut carrier =
        Cpl0Carrier::boot_with_interrupts(physical_inventory(), &image(), [&program, &program])
            .expect("real KVM CPU with native interrupt gates");
    assert_eq!(carrier.observe(1).expect("first user syscall").result, 0);
    carrier
        .fixture_stop_after_user_byte(1, 0x4_0000)
        .expect("stop CPU 1 while its user loop runs");
    carrier
        .fixture_stop_before_user_rip(1, load_rip)
        .expect("next user instruction is the loop load");
    assert_eq!(carrier.fixture_pending_irqs(1).unwrap(), 0);
    carrier
        .queue_resume_kick(1)
        .expect("queue KICK on stopped CPL3 CPU");
    carrier
        .fixture_run_until_pending_kick(1)
        .expect("guest KICK handler before continued user loop");
    assert_ne!(
        carrier
            .fixture_pending_irqs(1)
            .expect("retained IRQ reason")
            & 2,
        0,
        "guest KICK handler must run before the first syscall result"
    );
}

#[test]
fn stopped_cpl3_cpu_drops_a_retired_translation_before_its_next_load() {
    let mut editor = Vec::new();
    for phase in [2_u64, 3] {
        editor.extend_from_slice(&[0x48, 0xbf]); // mov rdi, phase
        editor.extend_from_slice(&phase.to_le_bytes());
        editor.extend_from_slice(&[0x48, 0xb8]); // mov rax, fixture edit
        editor.extend_from_slice(&OBSERVE_RETIRE_REPOINT.to_le_bytes());
        editor.extend_from_slice(&[0x0f, 0x05, 0x48, 0x89, 0xc7, 0x48, 0xb8]);
        editor.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
        editor.extend_from_slice(&[0x0f, 0x05]);
    }
    editor.extend_from_slice(&[0x0f, 0x0b]);
    let mut reader = vec![0xa0]; // mov al, [0x37000]
    reader.extend_from_slice(&0x3_7000_u64.to_le_bytes());
    reader.push(0xa2); // mov [0x40000], al
    reader.extend_from_slice(&0x4_0000_u64.to_le_bytes());
    reader.extend_from_slice(&[0xeb, 0xec]); // repeat the 20-byte load/store loop

    let mut carrier =
        Cpl0Carrier::boot_with_interrupts(physical_inventory(), &image(), [&editor, &reader])
            .expect("two native KVM CPUs with one retained page-table root");
    carrier.fixture_share_root(1, 0).expect("same MM root");
    carrier.fixture_write_backing_byte(0xd1_1000, 0x11).unwrap();
    assert_eq!(carrier.observe(0).expect("prepare old page").result, 1);
    carrier
        .fixture_stop_after_user_value(1, 0x4_0000, 0x11)
        .expect("reader warmed its old translation");
    carrier
        .fixture_stop_before_user_rip(1, carrick_vmm_kvm::cpl0_boot::USER_CODE + 0x1000)
        .expect("next user instruction is the stale-page load");
    let checks_before = carrier.fixture_kick_generation_checks(1).unwrap();
    carrier.fixture_write_backing_byte(0x4_0000, 0).unwrap();
    assert_eq!(carrier.observe(0).expect("retire old page").result, 1);
    let [(root, generation, ack), _] = carrier.fixture_shootdown_state();
    assert_eq!(root, 0x80_0000, "retirement must name the shared root");
    assert_eq!(carrier.fixture_shootdown_owner(0).unwrap(), (1, 1));
    assert_ne!(generation, 0, "retirement must publish a generation");
    assert!(ack[1] < generation, "stopped CPU must still owe its drain");
    assert!(carrier.fixture_shootdown_served(0, 1).unwrap() < generation);
    assert_eq!(
        carrier.fixture_kick_generation_checks(1).unwrap(),
        checks_before
    );
    carrier
        .fixture_run_until_user_fault(1, carrick_vmm_kvm::cpl0_boot::USER_CODE + 0x1000, 0x3_7000)
        .expect("first resumed load faults on the retired page");
    assert_ne!(carrier.fixture_pending_irqs(1).unwrap() & 2, 0);
    assert!(
        carrier.fixture_shootdown_state()[0].2[1] >= generation,
        "KICK must acknowledge the retirement before the first user load"
    );
    assert_eq!(carrier.fixture_shootdown_served(0, 1).unwrap(), generation);
    assert_eq!(
        carrier.fixture_kick_generation_checks(1).unwrap(),
        checks_before + 1
    );
}

/// Boot an editor and a reader on one root, warm the reader's translation of
/// the old page, stop the reader at CPL3 just before its next load of that
/// page, then retire the page on the editor. The editor's rendezvous skips
/// the stopped reader, so the reader is left owing the generation. Returns the
/// carrier, the owed generation and the reader's KICK count before reentry.
fn stopped_reader_owing_a_retirement() -> (Cpl0Carrier, u64, u64) {
    let mut editor = Vec::new();
    for phase in [2_u64, 3] {
        editor.extend_from_slice(&[0x48, 0xbf]); // mov rdi, phase
        editor.extend_from_slice(&phase.to_le_bytes());
        editor.extend_from_slice(&[0x48, 0xb8]); // mov rax, fixture edit
        editor.extend_from_slice(&OBSERVE_RETIRE_REPOINT.to_le_bytes());
        editor.extend_from_slice(&[0x0f, 0x05, 0x48, 0x89, 0xc7, 0x48, 0xb8]);
        editor.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
        editor.extend_from_slice(&[0x0f, 0x05]);
    }
    editor.extend_from_slice(&[0x0f, 0x0b]);
    let mut reader = vec![0xa0]; // mov al, [0x37000]
    reader.extend_from_slice(&0x3_7000_u64.to_le_bytes());
    reader.push(0xa2); // mov [0x40000], al
    reader.extend_from_slice(&0x4_0000_u64.to_le_bytes());
    reader.extend_from_slice(&[0xeb, 0xec]); // repeat the 20-byte load/store loop

    let mut carrier =
        Cpl0Carrier::boot_with_interrupts(physical_inventory(), &image(), [&editor, &reader])
            .expect("two native KVM CPUs with one retained page-table root");
    carrier.fixture_share_root(1, 0).expect("same MM root");
    carrier.fixture_write_backing_byte(0xd1_1000, 0x11).unwrap();
    assert_eq!(carrier.observe(0).expect("prepare old page").result, 1);
    carrier
        .fixture_stop_after_user_value(1, 0x4_0000, 0x11)
        .expect("reader warmed its old translation");
    carrier
        .fixture_stop_before_user_rip(1, carrick_vmm_kvm::cpl0_boot::USER_CODE + 0x1000)
        .expect("next user instruction is the stale-page load");
    let checks_before = carrier.fixture_kick_generation_checks(1).unwrap();
    carrier.fixture_write_backing_byte(0x4_0000, 0).unwrap();
    assert_eq!(carrier.observe(0).expect("retire old page").result, 1);
    let [(root, generation, ack), _] = carrier.fixture_shootdown_state();
    assert_eq!(root, 0x80_0000, "retirement must name the shared root");
    assert_ne!(generation, 0, "retirement must publish a generation");
    assert!(ack[1] < generation, "stopped CPU must still owe its drain");
    assert!(carrier.fixture_shootdown_served(0, 1).unwrap() < generation);
    (carrier, generation, checks_before)
}

/// #3076: a CPL3 CPU that stopped while delivering an accepted interrupt,
/// with shootdown debt, reenters through the production run admission. The
/// interrupt enters CPL0 first; the queued KICK settles the debt before the
/// next user instruction, so the stale-page load faults. The admission
/// refused this stop as a carrier fatal before.
#[test]
fn stopped_cpl3_cpu_delivering_an_interrupt_settles_shootdown_debt_before_user_code() {
    if run_with_two_exposed_cpus(
        "stopped_cpl3_cpu_delivering_an_interrupt_settles_shootdown_debt_before_user_code",
    ) {
        return;
    }
    use carrick_vmm_kvm::cpl0_boot::{PendingEvent, StoppedCpu};
    use carrick_x86::interrupts::RESCHED_VECTOR;
    let (mut carrier, generation, checks_before) = stopped_reader_owing_a_retirement();
    assert_eq!(carrier.fixture_read_backing_byte(0x4_0000).unwrap(), 0);
    let pending_before = carrier.fixture_pending_irqs(1).unwrap();
    carrier
        .fixture_stop_delivering_interrupt(1, RESCHED_VECTOR)
        .expect("reader stopped mid-delivery of RESCHED");
    assert_eq!(
        carrier.fixture_stopped_cpu(1).unwrap(),
        StoppedCpu::UserEventPending {
            event: PendingEvent::Interrupt {
                vector: RESCHED_VECTOR
            },
            rip: carrick_vmm_kvm::cpl0_boot::USER_CODE + 0x1000,
        }
    );
    carrier
        .fixture_run_until_user_fault(1, carrick_vmm_kvm::cpl0_boot::USER_CODE + 0x1000, 0x3_7000)
        .expect("reentry delivers the interrupt, then KICK, then the load faults");
    assert_eq!(
        carrier.fixture_read_backing_byte(0x4_0000).unwrap(),
        0,
        "no load of the retired page retired before the fault"
    );
    let pending = carrier.fixture_pending_irqs(1).unwrap();
    assert_eq!(pending_before & 4, 0, "RESCHED was not pending before");
    assert_ne!(pending & 4, 0, "the in-flight RESCHED was delivered");
    assert_ne!(pending & 2, 0, "the queued KICK was taken");
    assert_eq!(carrier.fixture_shootdown_served(0, 1).unwrap(), generation);
    assert!(carrier.fixture_shootdown_state()[0].2[1] >= generation);
    assert_eq!(
        carrier.fixture_kick_generation_checks(1).unwrap(),
        checks_before + 1,
        "exactly one reentry KICK settled the debt"
    );
}

/// #3076: the CPU stopped while delivering the KICK itself (two of the
/// three Go refusals). The admission queues a second KICK behind the one in
/// service; the debt is settled before the load, which faults, and both
/// KICKs are taken.
#[test]
fn stopped_cpl3_cpu_delivering_a_kick_settles_shootdown_debt_before_user_code() {
    if run_with_two_exposed_cpus(
        "stopped_cpl3_cpu_delivering_a_kick_settles_shootdown_debt_before_user_code",
    ) {
        return;
    }
    use carrick_vmm_kvm::cpl0_boot::{PendingEvent, StoppedCpu};
    use carrick_x86::interrupts::KICK_VECTOR;
    let (mut carrier, generation, checks_before) = stopped_reader_owing_a_retirement();
    carrier
        .fixture_stop_delivering_interrupt(1, KICK_VECTOR)
        .expect("reader stopped mid-delivery of KICK");
    assert_eq!(
        carrier.fixture_stopped_cpu(1).unwrap(),
        StoppedCpu::UserEventPending {
            event: PendingEvent::Interrupt {
                vector: KICK_VECTOR
            },
            rip: carrick_vmm_kvm::cpl0_boot::USER_CODE + 0x1000,
        }
    );
    carrier
        .fixture_run_until_user_fault(1, carrick_vmm_kvm::cpl0_boot::USER_CODE + 0x1000, 0x3_7000)
        .expect("reentry delivers both KICKs, then the load faults");
    assert_eq!(
        carrier.fixture_read_backing_byte(0x4_0000).unwrap(),
        0,
        "no load of the retired page retired before the fault"
    );
    assert_eq!(carrier.fixture_shootdown_served(0, 1).unwrap(), generation);
    assert!(carrier.fixture_shootdown_state()[0].2[1] >= generation);
    assert_eq!(
        carrier.fixture_kick_generation_checks(1).unwrap(),
        checks_before + 2,
        "the KICK in delivery and the queued reentry KICK were both taken"
    );
}

/// #3076: a CPL3 CPU stopped in a MOV SS interrupt shadow, with shootdown
/// debt, reenters through the production run admission. The editor has
/// already returned, so the shadowed instruction must not run on the stale
/// translation: the admission ends the shadow and the queued KICK settles the
/// debt first, so the load faults. The admission refused this stop as a
/// carrier fatal before.
#[test]
fn stopped_cpl3_cpu_in_an_interrupt_shadow_settles_shootdown_debt_before_user_code() {
    if run_with_two_exposed_cpus(
        "stopped_cpl3_cpu_in_an_interrupt_shadow_settles_shootdown_debt_before_user_code",
    ) {
        return;
    }
    use carrick_vmm_kvm::cpl0_boot::StoppedCpu;
    let (mut carrier, generation, checks_before) = stopped_reader_owing_a_retirement();
    carrier
        .fixture_stop_in_mov_ss_shadow(1)
        .expect("reader stopped in a MOV SS shadow");
    assert_eq!(
        carrier.fixture_stopped_cpu(1).unwrap(),
        StoppedCpu::UserShadowed {
            rip: carrick_vmm_kvm::cpl0_boot::USER_CODE + 0x1000,
        }
    );
    carrier
        .fixture_run_until_user_fault(1, carrick_vmm_kvm::cpl0_boot::USER_CODE + 0x1000, 0x3_7000)
        .expect("reentry takes KICK before the shadowed load, which faults");
    assert_eq!(
        carrier.fixture_read_backing_byte(0x4_0000).unwrap(),
        0,
        "the shadowed load did not run on the retired translation"
    );
    assert_ne!(carrier.fixture_pending_irqs(1).unwrap() & 2, 0);
    assert_eq!(carrier.fixture_shootdown_served(0, 1).unwrap(), generation);
    assert!(carrier.fixture_shootdown_state()[0].2[1] >= generation);
    assert_eq!(
        carrier.fixture_kick_generation_checks(1).unwrap(),
        checks_before + 1
    );
}

#[test]
fn two_running_vcpus_drop_stale_translation_on_shootdown() {
    if run_with_two_exposed_cpus("two_running_vcpus_drop_stale_translation_on_shootdown") {
        return;
    }
    let mut editor = Vec::new();
    for phase in [2_u64, 3] {
        editor.extend_from_slice(&[0x48, 0xbf]); // mov rdi, phase
        editor.extend_from_slice(&phase.to_le_bytes());
        editor.extend_from_slice(&[0x48, 0xb8]); // mov rax, fixture edit
        editor.extend_from_slice(&OBSERVE_RETIRE_REPOINT.to_le_bytes());
        editor.extend_from_slice(&[0x0f, 0x05, 0x48, 0x89, 0xc7, 0x48, 0xb8]);
        editor.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
        editor.extend_from_slice(&[0x0f, 0x05]);
    }
    editor.extend_from_slice(&[0x0f, 0x0b]);
    let mut reader = vec![0xa0]; // mov al, [0x37000]
    reader.extend_from_slice(&0x3_7000_u64.to_le_bytes());
    reader.push(0xa2); // mov [0x40000], al
    reader.extend_from_slice(&0x4_0000_u64.to_le_bytes());
    reader.extend_from_slice(&[0xeb, 0xec]); // repeat the 20-byte load/store loop

    let mut carrier =
        Cpl0Carrier::boot_with_interrupts(physical_inventory(), &image(), [&editor, &reader])
            .expect("two native KVM CPUs with one retained page-table root");
    carrier.fixture_share_root(1, 0).expect("same MM root");
    carrier.fixture_write_backing_byte(0xd1_1000, 0x11).unwrap();
    assert_eq!(carrier.observe(0).expect("prepare old page").result, 1);
    carrier
        .fixture_stop_after_user_value(1, 0x4_0000, 0x11)
        .expect("reader warmed its old translation");
    carrier
        .fixture_stop_before_user_rip(1, carrick_vmm_kvm::cpl0_boot::USER_CODE + 0x1000)
        .expect("reader stopped before user rip");
    let checks_before = carrier.fixture_kick_generation_checks(1).unwrap();
    carrier.fixture_write_backing_byte(0x4_0000, 0).unwrap();
    let result = carrier
        .fixture_two_running_cpus_shootdown_fault(
            0,
            1,
            carrick_vmm_kvm::cpl0_boot::USER_CODE + 0x1000,
            0x3_7000,
        )
        .expect("concurrent shootdown and user fault");
    assert_eq!(result, 1, "editor completed retirement");
    let [(root, generation, ack), _] = carrier.fixture_shootdown_state();
    assert_eq!(root, 0x80_0000, "retirement must name the shared root");
    assert_ne!(generation, 0, "retirement must publish a generation");
    if ack[1] >= generation {
        assert_eq!(carrier.fixture_shootdown_served(0, 1).unwrap(), generation);
        assert_eq!(
            carrier.fixture_kick_generation_checks(1).unwrap(),
            checks_before,
            "running CPU served shootdown via IPI, not KICK"
        );
    } else {
        assert_eq!(
            ack[1],
            generation - 1,
            "stopped CPU must owe exactly the retired generation: ack[1]={}, generation={}",
            ack[1],
            generation
        );
        assert_eq!(
            carrier.fixture_shootdown_served(0, 1).unwrap(),
            generation - 1,
            "stopped CPU served must reflect debt"
        );
        assert_eq!(
            carrier.fixture_kick_generation_checks(1).unwrap(),
            checks_before,
            "stopped CPU has not received reentry KICK yet"
        );
        carrier
            .fixture_resume_stopped_cpu(1)
            .expect("reentered stopped CPU settles debt");
        let [(_, _, resumed_ack), _] = carrier.fixture_shootdown_state();
        assert!(
            resumed_ack[1] >= generation,
            "stopped CPU must settle debt on reentry before user access: ack[1]={}, generation={}",
            resumed_ack[1],
            generation
        );
        assert_eq!(
            carrier.fixture_shootdown_served(0, 1).unwrap(),
            generation,
            "stopped CPU must serve generation on reentry"
        );
        assert_eq!(
            carrier.fixture_kick_generation_checks(1).unwrap(),
            checks_before + 1,
            "reentry KICK must increment kick checks"
        );
    }
}

/// #2579: a capacity decline of an owner-selected grant publication, refused
/// by the descriptor executor at the production #PF entry, reruns once with
/// the fault page alone; that page publishes and the access completes, and
/// the window's other pages are supplied by their own later faults.
#[test]
fn production_selected_grant_capacity_decline_reruns_with_the_fault_page() {
    let elf =
        kvm_pool_fixture::assemble_fixture("native_selected_grant_decline.S", &["-DCAPACITY"]);
    let outcome = run_instrumented_pool_fixture(&elf, 64);
    assert_eq!(
        outcome.run.exit_code, 7,
        "a capacity decline must rerun with the fault page and publish it: {:?}",
        outcome.run
    );
    assert_eq!(outcome.run.terminating_signal, None);
}

/// #2579: in a fork child holding inherited prepared outputs, an occupied
/// decline of a fresh window's publication reruns the access; the replan
/// publishes a window and the inherited pages keep their parent's data.
#[test]
fn production_selected_grant_occupied_decline_replans_in_a_fork_child() {
    let elf =
        kvm_pool_fixture::assemble_fixture("native_selected_grant_decline.S", &["-DINHERITED"]);
    let outcome = run_instrumented_pool_fixture(&elf, 64);
    assert_eq!(
        outcome.run.exit_code, 7,
        "an occupied decline must replan and publish: {:?}",
        outcome.run
    );
    assert_eq!(outcome.run.terminating_signal, None);
}

/// #2766: a selected window the reservation root no longer authenticates
/// (`StaleRoot`: a sibling thread unmapped or re-protected part of it between
/// the selection and its serve) is a stale selection, not a refused access.
/// The access reruns, reselects against the live mapping and completes; it
/// never surfaces as `kernel fault policy refused: reason 0x9`.
#[test]
fn production_selected_grant_stale_selection_reruns_the_access() {
    let elf = kvm_pool_fixture::assemble_fixture("native_selected_grant_decline.S", &["-DSTALE"]);
    let outcome = run_instrumented_pool_fixture(&elf, 64);
    assert_eq!(
        outcome.run.exit_code, 7,
        "a stale selection must rerun the access and publish it: {:?}",
        outcome.run
    );
    assert_eq!(outcome.run.terminating_signal, None);
}

/// #2579: a terminal descriptor refusal of an owner-selected publication is
/// the typed unresolved fault (reason 9) for the faulting access at the #PF
/// entry: no rerun or replan completes the access.
#[test]
fn production_selected_grant_terminal_decline_is_not_rerun() {
    let elf =
        kvm_pool_fixture::assemble_fixture("native_selected_grant_decline.S", &["-DTERMINAL"]);
    match try_run_instrumented_pool_fixture(&elf, 64) {
        Err(error) => {
            let error = error.to_string();
            assert!(
                // The carrier prints the reason and the record in hex: the
                // reason's upper bytes carry the deciding branch (#2668).
                error.contains("kernel fault policy refused: reason 0x9,")
                    && error.contains("vector: e,")
                    && error.contains("error_code: 6,"),
                "a terminal decline must surface as the unresolved write fault: {error}"
            );
        }
        Ok(outcome) => panic!(
            "a terminal decline was rerun and completed the access: {:?}",
            outcome.run
        ),
    }
}

#[test]
fn two_running_vcpus_fault_before_shootdown_ipi_acknowledges_in_guest() {
    let mut editor = Vec::new();
    for phase in [2_u64, 3] {
        editor.extend_from_slice(&[0x48, 0xbf]); // mov rdi, phase
        editor.extend_from_slice(&phase.to_le_bytes());
        editor.extend_from_slice(&[0x48, 0xb8]); // mov rax, fixture edit
        editor.extend_from_slice(&OBSERVE_RETIRE_REPOINT.to_le_bytes());
        editor.extend_from_slice(&[0x0f, 0x05, 0x48, 0x89, 0xc7, 0x48, 0xb8]);
        editor.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
        editor.extend_from_slice(&[0x0f, 0x05]);
    }
    editor.extend_from_slice(&[0x0f, 0x0b]);
    // Warm the retired leaf, then signal running admission on every gate loop.
    // The editor releases this gate only at the selected rendezvous hold.
    // Fault on a never-mapped address, independently of TLB eviction.
    let mut reader = vec![0xa0];
    reader.extend_from_slice(&0x3_7000_u64.to_le_bytes());
    reader.extend_from_slice(&[0x88, 0xc3]); // retain the actual warmed byte in bl
    reader.push(0xa2);
    reader.extend_from_slice(&0x4_0000_u64.to_le_bytes());
    reader.extend_from_slice(&[0x88, 0xd8, 0xa2]); // republish the actual byte, never a constant
    reader.extend_from_slice(&0x4_0000_u64.to_le_bytes());
    reader.push(0xa0);
    reader.extend_from_slice(&0x4_0008_u64.to_le_bytes());
    reader.extend_from_slice(&[0x84, 0xc0, 0x74, 0xe8]);
    let fault_rip = carrick_vmm_kvm::cpl0_boot::USER_CODE + 0x1000 + reader.len() as u64;
    reader.push(0xa0);
    reader.extend_from_slice(&0x3_8000_u64.to_le_bytes());
    reader.extend_from_slice(&[0x0f, 0x0b]);

    let mut carrier =
        Cpl0Carrier::boot_with_interrupts(physical_inventory(), &image(), [&editor, &reader])
            .expect("two native KVM CPUs with one retained page-table root");
    carrier.fixture_share_root(1, 0).expect("same MM root");
    carrier.fixture_write_backing_byte(0xd1_1000, 0x11).unwrap();
    carrier.fixture_write_backing_byte(0x4_0008, 0).unwrap();
    assert_eq!(carrier.observe(0).expect("prepare old page").result, 1);
    carrier
        .fixture_stop_after_user_value(1, 0x4_0000, 0x11)
        .expect("reader warmed its old translation");
    let checks_before = carrier.fixture_kick_generation_checks(1).unwrap();
    carrier.fixture_write_backing_byte(0x4_0000, 0).unwrap();
    let result = carrier
        .fixture_two_running_cpus_shootdown_fault_held_ipi(0, 1, fault_rip, 0x3_8000)
        .expect("concurrent shootdown and user fault with held IPI");
    assert_eq!(result, 1, "editor completed retirement");
    let [(root, generation, ack), _] = carrier.fixture_shootdown_state();
    assert_eq!(root, 0x80_0000, "retirement must name the shared root");
    assert_ne!(generation, 0, "retirement must publish a generation");
    assert!(
        ack[1] >= generation,
        "running CPU must acknowledge shootdown"
    );
    assert_eq!(carrier.fixture_shootdown_served(0, 1).unwrap(), generation);
    assert_eq!(
        carrier.fixture_kick_generation_checks(1).unwrap(),
        checks_before,
        "running CPU served shootdown via IPI, not KICK"
    );
}

#[test]
fn two_running_vcpus_stopped_with_debt_settles_on_reentry() {
    let mut editor = Vec::new();
    for phase in [2_u64, 3] {
        editor.extend_from_slice(&[0x48, 0xbf]); // mov rdi, phase
        editor.extend_from_slice(&phase.to_le_bytes());
        editor.extend_from_slice(&[0x48, 0xb8]); // mov rax, fixture edit
        editor.extend_from_slice(&OBSERVE_RETIRE_REPOINT.to_le_bytes());
        editor.extend_from_slice(&[0x0f, 0x05, 0x48, 0x89, 0xc7, 0x48, 0xb8]);
        editor.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
        editor.extend_from_slice(&[0x0f, 0x05]);
    }
    editor.extend_from_slice(&[0x0f, 0x0b]);
    // Warm the retired leaf, then signal running admission on every gate loop.
    // The editor releases this gate only at the selected rendezvous hold.
    // Fault on a never-mapped address, independently of TLB eviction.
    let mut reader = vec![0xa0];
    reader.extend_from_slice(&0x3_7000_u64.to_le_bytes());
    reader.extend_from_slice(&[0x88, 0xc3]); // retain the actual warmed byte in bl
    reader.push(0xa2);
    reader.extend_from_slice(&0x4_0000_u64.to_le_bytes());
    reader.extend_from_slice(&[0x88, 0xd8, 0xa2]); // republish the actual byte, never a constant
    reader.extend_from_slice(&0x4_0000_u64.to_le_bytes());
    reader.push(0xa0);
    reader.extend_from_slice(&0x4_0008_u64.to_le_bytes());
    reader.extend_from_slice(&[0x84, 0xc0, 0x74, 0xe8]);
    let fault_rip = carrick_vmm_kvm::cpl0_boot::USER_CODE + 0x1000 + reader.len() as u64;
    reader.push(0xa0);
    reader.extend_from_slice(&0x3_8000_u64.to_le_bytes());
    reader.extend_from_slice(&[0x0f, 0x0b]);

    let mut carrier =
        Cpl0Carrier::boot_with_interrupts(physical_inventory(), &image(), [&editor, &reader])
            .expect("two native KVM CPUs with one retained page-table root");
    carrier.fixture_share_root(1, 0).expect("same MM root");
    carrier.fixture_write_backing_byte(0xd1_1000, 0x11).unwrap();
    carrier.fixture_write_backing_byte(0x4_0008, 0).unwrap();
    assert_eq!(carrier.observe(0).expect("prepare old page").result, 1);
    carrier
        .fixture_stop_after_user_value(1, 0x4_0000, 0x11)
        .expect("reader warmed its old translation");
    let checks_before = carrier.fixture_kick_generation_checks(1).unwrap();
    carrier.fixture_write_backing_byte(0x4_0000, 0).unwrap();
    let result = carrier
        .fixture_two_running_cpus_shootdown_fault_held_publish(0, 1, fault_rip, 0x3_8000)
        .expect("concurrent shootdown with publication held until reader faults");
    assert_eq!(result, 1, "editor completed retirement");
    let [(root, generation, ack), _] = carrier.fixture_shootdown_state();
    assert_eq!(root, 0x80_0000, "retirement must name the shared root");
    assert_ne!(generation, 0, "retirement must publish a generation");
    assert_eq!(
        ack[1],
        generation - 1,
        "stopped reader must legitimately owe the retired generation: ack[1]={}, generation={}",
        ack[1],
        generation
    );
    assert_eq!(
        carrier.fixture_shootdown_served(0, 1).unwrap(),
        generation - 1,
        "stopped reader served must reflect debt"
    );
    assert_eq!(
        carrier.fixture_kick_generation_checks(1).unwrap(),
        checks_before,
        "stopped reader has not received reentry KICK yet"
    );
    carrier
        .fixture_resume_stopped_cpu(1)
        .expect("reentered stopped CPU settles debt");
    let [(_, _, resumed_ack), _] = carrier.fixture_shootdown_state();
    assert!(
        resumed_ack[1] >= generation,
        "stopped CPU must settle debt on reentry: ack[1]={}, generation={}",
        resumed_ack[1],
        generation
    );
    assert_eq!(
        carrier.fixture_shootdown_served(0, 1).unwrap(),
        generation,
        "stopped CPU must serve generation on reentry"
    );
    assert_eq!(
        carrier.fixture_kick_generation_checks(1).unwrap(),
        checks_before + 1,
        "reentry KICK must increment kick checks"
    );
}

#[test]
fn stopped_cpl0_cpu_drops_stale_translation_before_cpl0_access() {
    let mut editor = Vec::new();
    for phase in [2_u64, 3] {
        editor.extend_from_slice(&[0x48, 0xbf]); // mov rdi, phase
        editor.extend_from_slice(&phase.to_le_bytes());
        editor.extend_from_slice(&[0x48, 0xb8]); // mov rax, fixture edit
        editor.extend_from_slice(&OBSERVE_RETIRE_REPOINT.to_le_bytes());
        editor.extend_from_slice(&[0x0f, 0x05, 0x48, 0x89, 0xc7, 0x48, 0xb8]);
        editor.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
        editor.extend_from_slice(&[0x0f, 0x05]);
    }
    editor.extend_from_slice(&[0x0f, 0x0b]);

    let mut reader = vec![0x48, 0xbf]; // mov rdi, 0x3_7000
    reader.extend_from_slice(&0x3_7000_u64.to_le_bytes());
    reader.extend_from_slice(&[0x48, 0xb8]); // mov rax, OBSERVE_CPL0_UACCESS_SHOOTDOWN
    reader
        .extend_from_slice(&carrick_x86::cpl0_entry::OBSERVE_CPL0_UACCESS_SHOOTDOWN.to_le_bytes());
    reader.extend_from_slice(&[0x0f, 0x05]); // syscall -> warms TLB, stops on FORWARD_PORT, resumes, reads again, stops on second FORWARD_PORT
    reader.extend_from_slice(&[0x48, 0x89, 0xc7, 0x48, 0xb8]); // mov rdi, rax; mov rax, OBSERVE_NATIVE
    reader.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
    reader.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);

    let mut carrier =
        Cpl0Carrier::boot_with_interrupts(physical_inventory(), &image(), [&editor, &reader])
            .expect("two native KVM CPUs with one retained page-table root");
    carrier.fixture_share_root(1, 0).expect("same MM root");
    carrier.fixture_write_backing_byte(0xd1_1000, 0x11).unwrap();
    assert_eq!(carrier.observe(0).expect("prepare old page").result, 1);

    let frame1 = carrier
        .fixture_run_until_forward(1)
        .expect("reader stopped on first FORWARD_PORT in CPL0");
    assert_eq!(
        frame1.rbx, 0x11,
        "reader must hold proven warm translation reading 0x11 before stop"
    );

    assert_eq!(carrier.observe(0).expect("retire old page").result, 1);
    let [(root, generation, ack), _] = carrier.fixture_shootdown_state();
    assert_eq!(root, 0x80_0000);
    assert_ne!(generation, 0);
    assert!(
        ack[1] < generation,
        "stopped CPU in CPL0 must not prematurely acknowledge"
    );
    assert!(
        carrier.fixture_shootdown_served(0, 1).unwrap() < generation,
        "stopped CPU in CPL0 must still owe its drain"
    );
    assert!(
        carrier.fixture_last_seen_generation(1).unwrap() < generation,
        "stopped CPU in CPL0 must not have reloaded CR3 for new generation yet"
    );
    carrier.fixture_write_backing_byte(0xd1_1000, 0x22).unwrap();

    let frame2 = carrier
        .fixture_run_until_forward(1)
        .expect("resumed CPL0 user access stopped on second FORWARD_PORT");
    assert_eq!(
        frame2.rax as i64, -14,
        "resumed CPL0 user access must fault on unmapped page, not read stale TLB"
    );
    let [(_, generation, ack), _] = carrier.fixture_shootdown_state();
    assert!(
        ack[1] >= generation,
        "shootdown must be acknowledged after CPL0 settlement"
    );
    assert_eq!(
        carrier.fixture_shootdown_served(0, 1).unwrap(),
        generation,
        "shootdown must be served after CPL0 settlement"
    );
    assert_eq!(
        carrier.fixture_last_seen_generation(1).unwrap(),
        generation,
        "CR3 must be reloaded after CPL0 settlement"
    );
}

/// #3623: a stopped CPL0 CPU owes a shootdown for its live owner, and before
/// it reenters the sender's request cell is overwritten with a newer
/// generation naming a different owner (as on >2 CPUs when the sender drains
/// another MM). `service_shootdowns` must still reload the member's current
/// CR3 before acknowledging the newer generation: with CR3 reloaded the
/// resumed CPL0 user read faults (-14), whereas reverting to tuple-match-only
/// reload skips CR3, leaves the hardware TLB warm and reads the rewritten
/// backing byte (0x22) while still marking the request served.
#[test]
fn stopped_cpl0_cpu_drops_stale_translation_after_overwritten_shootdown() {
    let mut editor = Vec::new();
    for phase in [2_u64, 3] {
        editor.extend_from_slice(&[0x48, 0xbf]); // mov rdi, phase
        editor.extend_from_slice(&phase.to_le_bytes());
        editor.extend_from_slice(&[0x48, 0xb8]); // mov rax, fixture edit
        editor.extend_from_slice(&OBSERVE_RETIRE_REPOINT.to_le_bytes());
        editor.extend_from_slice(&[0x0f, 0x05, 0x48, 0x89, 0xc7, 0x48, 0xb8]);
        editor.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
        editor.extend_from_slice(&[0x0f, 0x05]);
    }
    editor.extend_from_slice(&[0x0f, 0x0b]);

    let mut reader = vec![0x48, 0xbf]; // mov rdi, 0x3_7000
    reader.extend_from_slice(&0x3_7000_u64.to_le_bytes());
    reader.extend_from_slice(&[0x48, 0xb8]); // mov rax, OBSERVE_CPL0_UACCESS_SHOOTDOWN
    reader
        .extend_from_slice(&carrick_x86::cpl0_entry::OBSERVE_CPL0_UACCESS_SHOOTDOWN.to_le_bytes());
    reader.extend_from_slice(&[0x0f, 0x05]); // warm TLB, stop on FORWARD_PORT, resume, read again
    reader.extend_from_slice(&[0x48, 0x89, 0xc7, 0x48, 0xb8]);
    reader.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
    reader.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);

    let mut carrier =
        Cpl0Carrier::boot_with_interrupts(physical_inventory(), &image(), [&editor, &reader])
            .expect("two native KVM CPUs with one retained page-table root");
    carrier.fixture_share_root(1, 0).expect("same MM root");
    carrier.fixture_write_backing_byte(0xd1_1000, 0x11).unwrap();
    assert_eq!(carrier.observe(0).expect("prepare old page").result, 1);

    let frame1 = carrier
        .fixture_run_until_forward(1)
        .expect("reader stopped on first FORWARD_PORT in CPL0");
    assert_eq!(
        frame1.rbx, 0x11,
        "reader must hold proven warm translation reading 0x11 before stop"
    );

    assert_eq!(carrier.observe(0).expect("retire old page").result, 1);
    let [(root, first_gen, ack), _] = carrier.fixture_shootdown_state();
    assert_eq!(root, 0x80_0000);
    assert_ne!(first_gen, 0);
    assert!(ack[1] < first_gen);
    assert!(carrier.fixture_shootdown_served(0, 1).unwrap() < first_gen);

    // Stage the multi-CPU overwrite into sender 0's request cell with a
    // distinct foreign owner tuple (asymmetric high-bit words) before CPU 1
    // reenters. On CPL0_CPU_COUNT=2 no second peer holds another MM, so the
    // test stages the exact >2-CPU sender publication here.
    let overwritten_gen = carrier
        .fixture_overwrite_shootdown_request(
            0,
            0xdead_0000,
            0x8000_0000_0000_0002,
            0x7000_0000_0000_0002,
        )
        .expect("stage overwritten shootdown request");
    assert!(overwritten_gen > first_gen);

    // Overwrite the retired backing frame in place (no madvise/EPT flush) so
    // a missed CR3 reload reads 0x22 through CPU 1's warm hardware TLB.
    carrier.fixture_write_backing_byte(0xd1_1000, 0x22).unwrap();

    let frame2 = carrier
        .fixture_run_until_forward(1)
        .expect("resumed CPL0 user access stopped on second FORWARD_PORT");
    assert_eq!(
        frame2.rax as i64, -14,
        "resumed CPL0 user access must fault (-EFAULT) after overwritten shootdown, \
         not read stale TLB byte {:#x}",
        frame2.rax
    );
    assert_eq!(
        carrier.fixture_shootdown_served(0, 1).unwrap(),
        overwritten_gen,
        "overwritten shootdown must be served after CPL0 settlement"
    );
    assert_eq!(
        carrier.fixture_last_seen_generation(1).unwrap(),
        overwritten_gen,
        "CR3 must be reloaded across an overwritten shootdown tuple"
    );
}

#[test]
fn shared_kernel_scheduler_routes_reschedule_to_peer_apic() {
    const INTERRUPT_WITNESS: u64 = 0xffff_ffff_ffff_ff40;
    let mut sender = vec![0x48, 0xbe]; // mov rsi, peer scheduler slot
    sender.extend_from_slice(&1_u64.to_le_bytes());
    sender.extend_from_slice(&[0x48, 0xbf]); // mov rdi, scheduler reschedule witness
    sender.extend_from_slice(&4_u64.to_le_bytes());
    sender.extend_from_slice(&[0x48, 0xb8]);
    sender.extend_from_slice(&INTERRUPT_WITNESS.to_le_bytes());
    sender.extend_from_slice(&[0x0f, 0x05, 0x48, 0x89, 0xc7, 0x48, 0xb8]);
    sender.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
    sender.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let receiver = program(&[(0xaced, 24)]);
    let mut carrier =
        Cpl0Carrier::boot_with_interrupts(physical_inventory(), &image(), [&sender, &receiver])
            .expect("two real KVM CPUs and shared CPL0 kernel");
    assert_eq!(
        carrier.observe(1).expect("peer baseline completion").result,
        0
    );
    assert_eq!(
        carrier
            .observe(0)
            .expect("scheduler send completion")
            .result,
        0
    );
    assert_ne!(
        carrier.lapic_register(1, 0x270).expect("peer IRR") & (1 << 2),
        0,
        "native reschedule vector must be queued on the peer APIC"
    );
}

#[test]
fn two_live_cpus_complete_mutual_root_shootdowns() {
    const INTERRUPT_WITNESS: u64 = 0xffff_ffff_ffff_ff40;
    let mut program = vec![0x48, 0xbf]; // mov rdi, rendezvous witness op
    program.extend_from_slice(&6_u64.to_le_bytes());
    program.extend_from_slice(&[0x48, 0xb8]); // mov rax, INTERRUPT_WITNESS
    program.extend_from_slice(&INTERRUPT_WITNESS.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x48, 0x89, 0xc7, 0x48, 0xb8]);
    program.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let mut carrier =
        Cpl0Carrier::boot_with_interrupts(physical_inventory(), &image(), [&program, &program])
            .expect("two live KVM CPUs");
    carrier.fixture_share_root(1, 0).expect("same MM root");
    let generations = carrier.fixture_observe_pair().unwrap_or_else(|error| {
        panic!(
            "mutual rendezvous: {error}; state={:?}",
            carrier.fixture_shootdown_state()
        )
    });
    assert!(
        generations
            .into_iter()
            .all(|generation| generation > 0 && generation < 100),
        "generations={generations:?}; state={:?}",
        carrier.fixture_shootdown_state()
    );
    assert_ne!(generations[0], generations[1]);
}

#[test]
fn shared_kernel_scheduler_ack_uses_spurious_sentinel() {
    const INTERRUPT_WITNESS: u64 = 0xffff_ffff_ffff_ff40;
    let mut program = vec![0x48, 0xbf]; // mov rdi, scheduler ack witness
    program.extend_from_slice(&5_u64.to_le_bytes());
    program.extend_from_slice(&[0x48, 0xb8]);
    program.extend_from_slice(&INTERRUPT_WITNESS.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x48, 0x89, 0xc7, 0x48, 0xb8]);
    program.extend_from_slice(&OBSERVE_NATIVE.to_le_bytes());
    program.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let mut carrier =
        Cpl0Carrier::boot_with_interrupts(physical_inventory(), &image(), [&program, &program])
            .expect("KVM image");
    assert_eq!(
        carrier
            .observe(0)
            .expect("scheduler interrupt acknowledgment")
            .result,
        i64::from(carrick_el1_abi::GIC_SPURIOUS_INTID)
    );
}

#[test]
fn file_region_guest_refuses_unpublished_binding() {
    let program = file_region_program(32, 1);
    let mut carrier =
        Cpl0Carrier::boot(physical_inventory(), &image(), [&program, &program]).expect("carrier");
    assert_eq!(
        carrier.observe(1).expect("intact binding control").result,
        3
    );
    carrier
        .fixture_bind_file_region(0, carrick_el1_abi::FileRegionBinding::UNPUBLISHED)
        .expect("never-bound fixture");
    let error = carrier
        .observe(0)
        .expect_err("unpublished binding must refuse access");
    assert!(
        error
            .to_string()
            .starts_with("hypervisor operation failed: CPL0 fatal exit: payload 0xf205,"),
        "{error}"
    );
}

/// Execute real Linux metadata syscalls in CPL0; any mismatch exits with the
/// numbered assertion. No read/write transfer is needed (#1756).
#[test]
fn production_pipe_metadata_stays_in_the_ring_namespace() {
    let mut code = Vec::new();
    let mut failures = Vec::new();
    fn mov(code: &mut Vec<u8>, register: u8, value: u64) {
        code.extend_from_slice(&[0x48, 0xb8 + register]);
        code.extend_from_slice(&value.to_le_bytes());
    }
    fn check(code: &mut Vec<u8>, failures: &mut Vec<usize>, expected: i32) {
        code.extend_from_slice(&[0x48, 0x3d]); // cmp rax, imm32
        code.extend_from_slice(&expected.to_le_bytes());
        code.extend_from_slice(&[0x0f, 0x85]); // jne fail
        failures.push(code.len());
        code.extend_from_slice(&[0; 4]);
    }
    fn call(code: &mut Vec<u8>, number: u64, args: [u64; 3]) {
        for (reg, arg) in [(7, args[0]), (6, args[1]), (2, args[2])] {
            mov(code, reg, arg);
        }
        mov(code, 0, number);
        code.extend_from_slice(&[0x0f, 0x05]);
    }
    // #1807: standard fd F_GETFD must have an x86 crossing on a decline.
    for fd in [0, 1, 2] {
        call(&mut code, 72, [fd, 1, 0]);
        check(&mut code, &mut failures, 0);
    }
    call(&mut code, 72, [31, 1, 0]);
    check(&mut code, &mut failures, -9);
    // Reserve writable user stack for pipe fds, stat, ioctl and empty path.
    code.extend_from_slice(&[0x48, 0x81, 0xec, 0x00, 0x04, 0x00, 0x00]);
    // pipe2(rsp, O_NONBLOCK), then read the allocated read fd into r12d.
    code.extend_from_slice(&[0x48, 0x89, 0xe7]);
    mov(&mut code, 6, carrick_abi::LINUX_O_NONBLOCK);
    mov(&mut code, 0, 293);
    code.extend_from_slice(&[0x0f, 0x05]);
    check(&mut code, &mut failures, 0);
    code.extend_from_slice(&[0x44, 0x8b, 0x24, 0x24]);
    // Every operation below resolves this exact ring-owned fd.
    for (nr, command, value, expected) in [
        (72, 3, 0, 2048), // F_GETFL
        (72, 4, 0, 0),    // F_SETFL
        (72, 3, 0, 0),
        (72, 2, 1, 0), // F_SETFD
        (72, 1, 0, 1),
        (72, 1032, 0, 65536),
        (72, 1031, 4096, 4096),
        (72, 1032, 0, 4096),
        (16, 0x5450, 0, 0), // FIONCLEX
        (72, 1, 0, 0),
        (16, 0x5451, 0, 0), // FIOCLEX
        (72, 1, 0, 1),
        (16, 0x5401, 0, -25),
        (8, 0, 0, -29),
    ] {
        code.extend_from_slice(&[0x4c, 0x89, 0xe7]); // rdi=r12
        mov(&mut code, 6, command);
        mov(&mut code, 2, value);
        mov(&mut code, 0, nr);
        code.extend_from_slice(&[0x0f, 0x05]);
        check(&mut code, &mut failures, expected);
    }
    // fstat into rsp+16, verify the x86 mode offset (24).
    code.extend_from_slice(&[0x4c, 0x89, 0xe7, 0x48, 0x8d, 0x74, 0x24, 0x10]);
    mov(&mut code, 0, 5);
    code.extend_from_slice(&[0x0f, 0x05]);
    check(&mut code, &mut failures, 0);
    code.extend_from_slice(&[0x8b, 0x44, 0x24, 0x28]);
    check(
        &mut code,
        &mut failures,
        (carrick_abi::LINUX_S_IFIFO | 0o600) as i32,
    );
    // FIONREAD on the empty pipe writes zero.
    code.extend_from_slice(&[0x4c, 0x89, 0xe7]);
    mov(&mut code, 6, carrick_abi::LINUX_FIONREAD);
    code.extend_from_slice(&[0x48, 0x8d, 0x54, 0x24, 0x10]);
    mov(&mut code, 0, 16);
    code.extend_from_slice(&[0x0f, 0x05]);
    check(&mut code, &mut failures, 0);
    code.extend_from_slice(&[0x8b, 0x44, 0x24, 0x10]);
    check(&mut code, &mut failures, 0);
    // FIONBIO imports a scalar through shared user-copy, changing this OFD.
    code.extend_from_slice(&[0xc7, 0x44, 0x24, 0x10, 1, 0, 0, 0]);
    code.extend_from_slice(&[0x4c, 0x89, 0xe7]);
    mov(&mut code, 6, carrick_abi::LINUX_FIONBIO);
    code.extend_from_slice(&[0x48, 0x8d, 0x54, 0x24, 0x10]);
    mov(&mut code, 0, 16);
    code.extend_from_slice(&[0x0f, 0x05]);
    check(&mut code, &mut failures, 0);
    // Empty-path newfstatat uses the same x86 stat encoder.
    code.extend_from_slice(&[0xc6, 0x84, 0x24, 0x00, 0x02, 0, 0, 0]);
    code.extend_from_slice(&[0x4c, 0x89, 0xe7, 0x48, 0x8d, 0xb4, 0x24, 0x00, 0x02, 0, 0]);
    code.extend_from_slice(&[0x48, 0x8d, 0x54, 0x24, 0x10]);
    code.extend_from_slice(&[0x49, 0xba]);
    code.extend_from_slice(&carrick_abi::LINUX_AT_EMPTY_PATH.to_le_bytes());
    mov(&mut code, 0, 262);
    code.extend_from_slice(&[0x0f, 0x05]);
    check(&mut code, &mut failures, 0);
    code.extend_from_slice(&[0x8b, 0x44, 0x24, 0x28]);
    check(
        &mut code,
        &mut failures,
        (carrick_abi::LINUX_S_IFIFO | 0o600) as i32,
    );
    // Save inode, stat the other end and require exact identity equality.
    code.extend_from_slice(&[0x4c, 0x8b, 0x74, 0x24, 0x18]); // r14=ino
    code.extend_from_slice(&[0x8b, 0x7c, 0x24, 0x04, 0x48, 0x8d, 0x74, 0x24, 0x10]);
    mov(&mut code, 0, 5);
    code.extend_from_slice(&[0x0f, 0x05]);
    check(&mut code, &mut failures, 0);
    code.extend_from_slice(&[0x31, 0xc0, 0x4c, 0x39, 0x74, 0x24, 0x18, 0x0f, 0x94, 0xc0]);
    check(&mut code, &mut failures, 1);
    // A second live pipe must have a different inode.
    code.extend_from_slice(&[0x48, 0x8d, 0xbc, 0x24, 0xc8, 0, 0, 0]);
    mov(&mut code, 6, 0);
    mov(&mut code, 0, 293);
    code.extend_from_slice(&[0x0f, 0x05]);
    check(&mut code, &mut failures, 0);
    code.extend_from_slice(&[
        0x8b, 0xbc, 0x24, 0xc8, 0, 0, 0, 0x48, 0x8d, 0x74, 0x24, 0x10,
    ]);
    mov(&mut code, 0, 5);
    code.extend_from_slice(&[0x0f, 0x05]);
    check(&mut code, &mut failures, 0);
    code.extend_from_slice(&[0x31, 0xc0, 0x4c, 0x39, 0x74, 0x24, 0x18, 0x0f, 0x95, 0xc0]);
    check(&mut code, &mut failures, 1);
    for (nr, command, value, expected) in [
        (72, 3, 0, 2048),
        (72, 0, 31, 31),        // F_DUPFD
        (33, 31, 0, 31),        // dup2
        (292, 31, 0x80000, 31), // dup3
        (3, 0, 0, 0),           // close
        (3, 0, 0, -9),
    ] {
        code.extend_from_slice(&[0x4c, 0x89, 0xe7]);
        mov(&mut code, 6, command);
        mov(&mut code, 2, value);
        mov(&mut code, 0, nr);
        code.extend_from_slice(&[0x0f, 0x05]);
        check(&mut code, &mut failures, expected);
    }
    // NULL path without AT_EMPTY_PATH is EFAULT, not an empty path (Linux
    // 6.11+ accepts NULL only with the flag), for the live dup of the pipe
    // in fd 31 and for r12, the ring-owned read end closed just above (an fd
    // the ring never owned forwards instead of pinning), and never touches
    // the stat buffer.
    for (closed_r12, flags, expected) in [
        (false, 0, -14),
        (true, 0, -14),
        (true, carrick_abi::LINUX_AT_EMPTY_PATH, -9),
    ] {
        code.extend_from_slice(&[0xc7, 0x44, 0x24, 0x28, 0x5a, 0x5a, 0x5a, 0x5a]);
        if closed_r12 {
            code.extend_from_slice(&[0x4c, 0x89, 0xe7]);
        } else {
            mov(&mut code, 7, 31);
        }
        mov(&mut code, 6, 0);
        code.extend_from_slice(&[0x48, 0x8d, 0x54, 0x24, 0x10]);
        code.extend_from_slice(&[0x49, 0xba]);
        code.extend_from_slice(&flags.to_le_bytes());
        mov(&mut code, 0, 262);
        code.extend_from_slice(&[0x0f, 0x05]);
        check(&mut code, &mut failures, expected);
        code.extend_from_slice(&[0x8b, 0x44, 0x24, 0x28]);
        check(&mut code, &mut failures, 0x5a5a5a5a);
    }
    call(&mut code, 231, [0, 0, 0]);
    for (index, offset) in failures.into_iter().enumerate() {
        let relative = (code.len() as i64 - offset as i64 - 4) as i32;
        code[offset..offset + 4].copy_from_slice(&relative.to_le_bytes());
        call(&mut code, 231, [index as u64 + 1, 0, 0]);
    }
    code.extend_from_slice(&[0x0f, 0x0b]);
    let outcome = run_pool_fixture(&production_probe_elf(&code), 128);
    assert_eq!(outcome.run.exit_code, 0, "numbered metadata assertion");
    assert!(outcome.run.stdout.is_empty());
    assert!(outcome.run.stderr.is_empty());
}

/// Witness 3 & 5 (#2070): CPL0 x86 signal-frame copy encountering address-space
/// owner contention (`INJECT_ROOT_BUSY_ONCE`) or transient service refusal
/// (`INJECT_OWNED_COPY_BUSY_ONCE`) must park on the existing continuation,
/// keep the dequeued signal owned without forcing SIGSEGV, and deliver the
/// original handler once after resume.
fn run_production_signal_frame_contention_probe(busy_service_mode: bool) {
    const IMAGE_BASE: u64 = 0x0040_0000;
    const CODE_BASE: u64 = 0x0040_00b0;
    const INJECT_EDITOR_BUSY_ONCE: u64 = 0xffff_ffff_ffff_fe11;
    const INJECT_WAIT_PARK_CENSUS: u64 = 0xffff_ffff_ffff_fe13;
    const INJECT_OWNED_COPY_BUSY_ONCE: u64 = 0xffff_ffff_ffff_fe1b;
    const INJECT_OWNED_COPY_CENSUS: u64 = 0xffff_ffff_ffff_fe1c;

    let mut code = Vec::new();
    let mut failures = Vec::new();

    for (register, value) in [
        (&[0x48, 0xbf][..], IMAGE_BASE + 0x4000),
        (&[0x48, 0xbe], 0xb000),
        (&[0x48, 0xba], 3),
        (&[0x49, 0xba], 0x32),
        (&[0x49, 0xb8], u64::MAX),
        (&[0x49, 0xb9], 0),
        (&[0x48, 0xb8], 9),
    ] {
        append_mov(&mut code, register, value);
    }
    code.extend_from_slice(&[0x0f, 0x05, 0x48, 0x85, 0xc0, 0x0f, 0x88]);
    failures.push(code.len());
    code.extend_from_slice(&0_i32.to_le_bytes());

    code.extend_from_slice(&[0x48, 0xbc]); // movabs rsp, stack
    let stack_pointer = code.len();
    code.extend_from_slice(&0_u64.to_le_bytes());
    for offset in (0x4000_u64..=0xe000).step_by(0x1000) {
        append_mov(&mut code, &[0x48, 0xb8], IMAGE_BASE + offset);
        code.extend_from_slice(&[0xc6, 0x00, 0x00]);
    }

    append_mov(&mut code, &[0x48, 0xbf], 10);
    code.extend_from_slice(&[0x48, 0xbe]);
    let action_pointer = code.len();
    code.extend_from_slice(&0_u64.to_le_bytes());
    code.extend_from_slice(&[0x31, 0xd2]);
    append_mov(&mut code, &[0x49, 0xba], 8);
    append_mov(&mut code, &[0x48, 0xb8], 13);
    code.extend_from_slice(&[0x0f, 0x05]);
    append_result_check(&mut code, &mut failures, 0);

    append_mov(&mut code, &[0x48, 0xb8], 39);
    code.extend_from_slice(&[0x0f, 0x05, 0x49, 0x89, 0xc4]);

    let inject = if busy_service_mode {
        INJECT_OWNED_COPY_BUSY_ONCE
    } else {
        INJECT_EDITOR_BUSY_ONCE
    };
    append_mov(&mut code, &[0x48, 0xb8], inject);
    code.extend_from_slice(&[0x0f, 0x05]);
    append_result_check(&mut code, &mut failures, 0);

    code.extend_from_slice(&[0x4c, 0x89, 0xe7]);
    append_mov(&mut code, &[0x48, 0xbe], 10);
    append_mov(&mut code, &[0x48, 0xb8], 62);
    code.extend_from_slice(&[0x0f, 0x05]);
    append_result_check(&mut code, &mut failures, 0);

    code.extend_from_slice(&[0x48, 0xb8]);
    let check_counter_ptr = code.len();
    code.extend_from_slice(&0_u64.to_le_bytes());
    code.extend_from_slice(&[0x48, 0x8b, 0x00]);
    append_result_check(&mut code, &mut failures, 1);

    if busy_service_mode {
        append_mov(&mut code, &[0x48, 0xb8], INJECT_OWNED_COPY_CENSUS);
        code.extend_from_slice(&[0x0f, 0x05]);
        code.extend_from_slice(&[0x48, 0xb9]);
        code.extend_from_slice(&0x0000_0001_0000_0001_u64.to_le_bytes());
        code.extend_from_slice(&[0x48, 0x39, 0xc8, 0x0f, 0x85]);
        failures.push(code.len());
        code.extend_from_slice(&0_i32.to_le_bytes());
    } else {
        append_mov(&mut code, &[0x48, 0xb8], INJECT_WAIT_PARK_CENSUS);
        code.extend_from_slice(&[0x0f, 0x05]);
        append_result_check(&mut code, &mut failures, 1);
    }

    append_mov(&mut code, &[0x48, 0xbf], 7);
    append_mov(&mut code, &[0x48, 0xb8], 231);
    code.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    let failure = code.len();
    append_mov(&mut code, &[0x48, 0xbf], 9);
    append_mov(&mut code, &[0x48, 0xb8], 231);
    code.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);
    for branch in failures {
        let delta = i32::try_from(failure as isize - (branch as isize + 4)).unwrap();
        code[branch..branch + 4].copy_from_slice(&delta.to_le_bytes());
    }

    let handler = CODE_BASE + code.len() as u64;
    code.extend_from_slice(&[0x48, 0xb8]);
    let handler_counter_ptr = code.len();
    code.extend_from_slice(&0_u64.to_le_bytes());
    code.extend_from_slice(&[0x48, 0xff, 0x00, 0xc3]);
    let restorer = CODE_BASE + code.len() as u64;
    code.extend_from_slice(&[0xb8, 15, 0, 0, 0, 0x0f, 0x05, 0x0f, 0x0b]);
    while (0xb0 + code.len()) % 8 != 0 {
        code.push(0x90);
    }
    let counter = IMAGE_BASE + 0x4000;
    let action = CODE_BASE + code.len() as u64;
    code.extend_from_slice(&handler.to_le_bytes());
    code.extend_from_slice(&0x8400_0000_u64.to_le_bytes());
    code.extend_from_slice(&restorer.to_le_bytes());
    code.extend_from_slice(&0_u64.to_le_bytes());

    let stack_top = IMAGE_BASE + 0xe000;
    code[stack_pointer..stack_pointer + 8].copy_from_slice(&stack_top.to_le_bytes());
    code[action_pointer..action_pointer + 8].copy_from_slice(&action.to_le_bytes());
    code[check_counter_ptr..check_counter_ptr + 8].copy_from_slice(&counter.to_le_bytes());
    code[handler_counter_ptr..handler_counter_ptr + 8].copy_from_slice(&counter.to_le_bytes());

    let outcome = run_instrumented_pool_fixture(&production_probe_elf(&code), 64);
    assert_eq!(
        outcome.run.exit_code, 7,
        "busy_service_mode={busy_service_mode} signal frame contention must park and deliver once (exit={})",
        outcome.run.exit_code
    );
}

#[test]
fn production_signal_frame_owner_wait_parks_and_delivers_once() {
    run_production_signal_frame_contention_probe(false);
}

#[test]
fn production_signal_frame_busy_once_retains_and_delivers_once() {
    run_production_signal_frame_contention_probe(true);
}

/// Witness 4 (#2070): A genuine fault on the signal stack (unmapped or PROT_READ)
/// still forces SIGSEGV with Linux's SI_KERNEL (si_code == 128, si_addr == 0).
#[test]
fn production_signal_frame_real_fault_delivers_sigsegv_si_kernel() {
    const IMAGE_BASE: u64 = 0x0040_0000;
    const CODE_BASE: u64 = 0x0040_00b0;
    for read_only in [false, true] {
        let mut code = Vec::new();
        let mut failures = Vec::new();

        for (register, value) in [
            (&[0x48, 0xbf][..], IMAGE_BASE + 0x4000),
            (&[0x48, 0xbe], 0xb000),
            (&[0x48, 0xba], 3),
            (&[0x49, 0xba], 0x32),
            (&[0x49, 0xb8], u64::MAX),
            (&[0x49, 0xb9], 0),
            (&[0x48, 0xb8], 9),
        ] {
            append_mov(&mut code, register, value);
        }
        code.extend_from_slice(&[0x0f, 0x05, 0x48, 0x85, 0xc0, 0x0f, 0x88]);
        failures.push(code.len());
        code.extend_from_slice(&0_i32.to_le_bytes());

        code.extend_from_slice(&[0x48, 0xbc]);
        let stack_pointer = code.len();
        code.extend_from_slice(&0_u64.to_le_bytes());
        for offset in (0x4000_u64..=0xe000).step_by(0x1000) {
            append_mov(&mut code, &[0x48, 0xb8], IMAGE_BASE + offset);
            code.extend_from_slice(&[0xc6, 0x00, 0x00]);
        }

        code.extend_from_slice(&[0x48, 0xbf]);
        let altstack_pointer = code.len();
        code.extend_from_slice(&0_u64.to_le_bytes());
        code.extend_from_slice(&[0x31, 0xf6]);
        append_mov(&mut code, &[0x48, 0xb8], 131);
        code.extend_from_slice(&[0x0f, 0x05]);
        append_result_check(&mut code, &mut failures, 0);

        append_mov(&mut code, &[0x48, 0xbf], 11);
        code.extend_from_slice(&[0x48, 0xbe]);
        let segv_action_pointer = code.len();
        code.extend_from_slice(&0_u64.to_le_bytes());
        code.extend_from_slice(&[0x31, 0xd2]);
        append_mov(&mut code, &[0x49, 0xba], 8);
        append_mov(&mut code, &[0x48, 0xb8], 13);
        code.extend_from_slice(&[0x0f, 0x05]);
        append_result_check(&mut code, &mut failures, 0);

        append_mov(&mut code, &[0x48, 0xbf], 10);
        code.extend_from_slice(&[0x48, 0xbe]);
        let usr1_action_pointer = code.len();
        code.extend_from_slice(&0_u64.to_le_bytes());
        code.extend_from_slice(&[0x31, 0xd2]);
        append_mov(&mut code, &[0x49, 0xba], 8);
        append_mov(&mut code, &[0x48, 0xb8], 13);
        code.extend_from_slice(&[0x0f, 0x05]);
        append_result_check(&mut code, &mut failures, 0);

        append_mov(&mut code, &[0x48, 0xb8], 39);
        code.extend_from_slice(&[0x0f, 0x05, 0x49, 0x89, 0xc4]);

        if read_only {
            append_mov(&mut code, &[0x48, 0xbf], IMAGE_BASE + 0xa000);
            append_mov(&mut code, &[0x48, 0xbe], 0x4000);
            append_mov(&mut code, &[0x48, 0xba], 1);
            append_mov(&mut code, &[0x48, 0xb8], 10);
            code.extend_from_slice(&[0x0f, 0x05]);
            append_result_check(&mut code, &mut failures, 0);
            append_mov(&mut code, &[0x48, 0xbc], IMAGE_BASE + 0xe000);
        } else {
            append_mov(&mut code, &[0x48, 0xbc], 0x7000_0000);
        }

        code.extend_from_slice(&[0x4c, 0x89, 0xe7]);
        append_mov(&mut code, &[0x48, 0xbe], 10);
        append_mov(&mut code, &[0x48, 0xb8], 62);
        code.extend_from_slice(&[0x0f, 0x05]);

        let failure = code.len();
        append_mov(&mut code, &[0x48, 0xbf], 9);
        append_mov(&mut code, &[0x48, 0xb8], 231);
        code.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);

        let segv_handler = CODE_BASE + code.len() as u64;
        code.extend_from_slice(&[0x48, 0x83, 0xff, 11, 0x0f, 0x85]);
        failures.push(code.len());
        code.extend_from_slice(&0_i32.to_le_bytes());
        code.extend_from_slice(&[0x81, 0x7e, 0x08, 0x80, 0x00, 0x00, 0x00, 0x0f, 0x85]);
        failures.push(code.len());
        code.extend_from_slice(&0_i32.to_le_bytes());
        code.extend_from_slice(&[0x48, 0x83, 0x7e, 0x10, 0x00, 0x0f, 0x85]);
        failures.push(code.len());
        code.extend_from_slice(&0_i32.to_le_bytes());
        append_mov(&mut code, &[0x48, 0xbf], 7);
        append_mov(&mut code, &[0x48, 0xb8], 231);
        code.extend_from_slice(&[0x0f, 0x05, 0x0f, 0x0b]);

        for branch in failures {
            let delta = i32::try_from(failure as isize - (branch as isize + 4)).unwrap();
            code[branch..branch + 4].copy_from_slice(&delta.to_le_bytes());
        }

        let usr1_handler = CODE_BASE + code.len() as u64;
        code.extend_from_slice(&[0xbf, 8, 0, 0, 0, 0xb8, 231, 0, 0, 0, 0x0f, 0x05, 0x0f, 0x0b]);
        let restorer = CODE_BASE + code.len() as u64;
        code.extend_from_slice(&[0xb8, 15, 0, 0, 0, 0x0f, 0x05, 0x0f, 0x0b]);
        while (0xb0 + code.len()) % 8 != 0 {
            code.push(0x90);
        }
        let segv_action = CODE_BASE + code.len() as u64;
        code.extend_from_slice(&segv_handler.to_le_bytes());
        code.extend_from_slice(&0x0c00_0004_u64.to_le_bytes());
        code.extend_from_slice(&restorer.to_le_bytes());
        code.extend_from_slice(&0_u64.to_le_bytes());

        let usr1_action = CODE_BASE + code.len() as u64;
        code.extend_from_slice(&usr1_handler.to_le_bytes());
        code.extend_from_slice(&0x0400_0000_u64.to_le_bytes());
        code.extend_from_slice(&restorer.to_le_bytes());
        code.extend_from_slice(&0_u64.to_le_bytes());

        let altstack_record = CODE_BASE + code.len() as u64;
        code.extend_from_slice(&(IMAGE_BASE + 0x4000).to_le_bytes());
        code.extend_from_slice(&0_u64.to_le_bytes());
        code.extend_from_slice(&0x4000_u64.to_le_bytes());

        let initial_sp = IMAGE_BASE + 0x9000;
        code[stack_pointer..stack_pointer + 8].copy_from_slice(&initial_sp.to_le_bytes());
        code[altstack_pointer..altstack_pointer + 8]
            .copy_from_slice(&altstack_record.to_le_bytes());
        code[segv_action_pointer..segv_action_pointer + 8]
            .copy_from_slice(&segv_action.to_le_bytes());
        code[usr1_action_pointer..usr1_action_pointer + 8]
            .copy_from_slice(&usr1_action.to_le_bytes());

        let outcome = run_pool_fixture(&production_probe_elf(&code), 64);
        assert_eq!(
            outcome.run.exit_code, 7,
            "read_only={read_only} real signal stack fault must deliver SIGSEGV with SI_KERNEL (exit={})",
            outcome.run.exit_code
        );
    }
}

/// #2071 witness 4 (x86 CPL0/KVM twin of witness 1): two threads of one
/// native x86_64 process each call blocking `wait4` on distinct forked
/// children while both children are still alive (`FUTEX_WAIT`). On unmodified
/// `main`, the second waiter gets `-EAGAIN` (`-11`, reported as exit `111`);
/// with per-member wait continuations, both block and each reaps its own child.
#[test]
fn production_two_threads_blocking_wait4_reap_distinct_children() {
    const TEST_NAME: &str = "production_two_threads_blocking_wait4_reap_distinct_children";
    if !in_bounded_child(TEST_NAME, Duration::from_secs(20)) {
        return;
    }

    let asm = r#"
.global _start
.text
_start:
    /* mmap(NULL, 0x3000, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) */
    xor %edi, %edi
    mov $0x3000, %esi
    mov $3, %edx
    mov $0x22, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    test %rax, %rax
    js fail_mmap
    mov %rax, %r12

    /* Shared layout in %r12:
     * +0x00: u32 worker tid / CLEARTID word
     * +0x10: i32 child_a_pid
     * +0x18: i32 child_b_pid
     * +0x20: i32 status_a
     * +0x28: i32 status_b
     * +0x30: i32 worker_result (22 on success, 100 + errno on wait4 error)
     * +0x38: u32 child_futex_word (0)
     * +0x40: timespec join_timeout = { 5, 0 }
     * +0x50: timespec wait_a = { 0, 80000000 }
     * +0x60: timespec wait_b = { 0, 140000000 }
     */
    movq $5, 0x40(%r12)
    movq $0, 0x48(%r12)
    movq $0, 0x50(%r12)
    movq $80000000, 0x58(%r12)
    movq $0, 0x60(%r12)
    movq $140000000, 0x68(%r12)

    /* Fork child_a: blocks 80 ms in ring FUTEX_WAIT, then exits 11. */
    mov $57, %eax
    syscall
    test %eax, %eax
    js leader_errno
    jz child_a
    mov %eax, 0x10(%r12)

    /* Fork child_b: blocks 140 ms in ring FUTEX_WAIT, then exits 22. */
    mov $57, %eax
    syscall
    test %eax, %eax
    js leader_errno
    jz child_b
    mov %eax, 0x18(%r12)

    /* Clone sibling worker thread (CLONE_VM..CLONE_CHILD_CLEARTID|SETTID). */
    mov $0x013d0f00, %edi
    lea 0x2ff0(%r12), %rsi
    mov %r12, %rdx
    mov %r12, %r10
    lea 0x100(%r12), %r8
    mov $56, %eax
    syscall
    test %rax, %rax
    js leader_errno
    jz worker_thread
    mov %eax, %r13d

    /* Leader calls blocking wait4(child_a_pid, &status_a, 0, NULL). */
    xor %r14d, %r14d
    mov 0x10(%r12), %edi
    lea 0x20(%r12), %rsi
    xor %edx, %edx
    xor %r10d, %r10d
    mov $61, %eax
    syscall
    test %rax, %rax
    jns leader_wait_ok
    neg %eax
    add $100, %eax
    mov %eax, %r14d
    jmp join_loop

leader_wait_ok:
    cmp 0x10(%r12), %eax
    jne fail_pid_a
    mov 0x20(%r12), %eax
    cmp $(11 << 8), %eax
    jne fail_status_a

    /* Join worker via CLONE_CHILD_CLEARTID futex word at 0(%r12). */
join_loop:
    mov (%r12), %edx
    test %edx, %edx
    jz joined
    mov %r12, %rdi
    xor %esi, %esi
    lea 0x40(%r12), %r10
    mov $202, %eax
    syscall
    cmp $-110, %rax
    je fail_join_timeout
    jmp join_loop

joined:
    test %r14d, %r14d
    jnz exit_leader_err
    mov 0x30(%r12), %edi
    cmp $22, %edi
    jne die
    mov $7, %edi
    jmp die

exit_leader_err:
    mov %r14d, %edi
    jmp die

worker_thread:
    /* Worker calls blocking wait4(child_b_pid, &status_b, 0, NULL). */
    mov 0x18(%r12), %edi
    lea 0x28(%r12), %rsi
    xor %edx, %edx
    xor %r10d, %r10d
    mov $61, %eax
    syscall
    test %rax, %rax
    js worker_errno
    cmp 0x18(%r12), %eax
    jne worker_bad_pid
    mov 0x28(%r12), %eax
    cmp $(22 << 8), %eax
    jne worker_bad_status
    movl $22, 0x30(%r12)
    jmp worker_exit

worker_errno:
    neg %eax
    add $100, %eax
    mov %eax, 0x30(%r12)
    jmp worker_exit
worker_bad_pid:
    movl $96, 0x30(%r12)
    jmp worker_exit
worker_bad_status:
    movl $97, 0x30(%r12)
worker_exit:
    xor %edi, %edi
    mov $60, %eax
    syscall
    ud2

child_a:
    lea 0x38(%r12), %rdi
    xor %esi, %esi
    xor %edx, %edx
    lea 0x50(%r12), %r10
    mov $202, %eax
    syscall
    mov $11, %edi
    mov $231, %eax
    syscall
    ud2

child_b:
    lea 0x38(%r12), %rdi
    xor %esi, %esi
    xor %edx, %edx
    lea 0x60(%r12), %r10
    mov $202, %eax
    syscall
    mov $22, %edi
    mov $231, %eax
    syscall
    ud2

leader_errno:
    neg %eax
    add $100, %eax
    mov %eax, %edi
    jmp die

fail_mmap:
    mov $91, %edi
    jmp die
fail_pid_a:
    mov $92, %edi
    jmp die
fail_status_a:
    mov $93, %edi
    jmp die
fail_join_timeout:
    mov $94, %edi
die:
    mov $231, %eax
    syscall
    ud2
"#;

    let dir = tempfile::tempdir().expect("tempdir for x86 wait4 witness");
    let src = dir.path().join("witness.S");
    let out = dir.path().join("witness");
    std::fs::write(&src, asm).expect("write witness.S");
    let compiled = std::process::Command::new("timeout")
        .args([
            "10",
            "cc",
            "-nostdlib",
            "-static",
            "-no-pie",
            "-Wl,--build-id=none",
        ])
        .arg(&src)
        .arg("-o")
        .arg(&out)
        .output()
        .expect("compile x86 wait4 witness");
    assert!(
        compiled.status.success(),
        "assemble failed: {}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let elf = std::fs::read(&out).expect("read compiled ELF");
    let outcome = run_pool_fixture(&elf, 64);
    assert_eq!(
        outcome.run.exit_code, 7,
        "two-thread x86 wait4 failed (100 + n reports errno n, 111 = EAGAIN): {:?}",
        outcome.run
    );
    assert_eq!(outcome.run.terminating_signal, None);
}

/// #2095: the leader's fork holds its process's birth reservation
/// (`reserve_birth`, held by the fixture image at MM preparation) while the
/// worker thread on the other CPU calls blocking `wait4` for an exited child.
/// Contention is "not now": the worker parks on the reservation's release
/// and reaps the zombie, never failing with -EAGAIN. The worker's park
/// releases the held fork; on a failed wait the worker releases it itself.
#[test]
fn production_wait4_reaps_zombie_while_sibling_fork_holds_birth_reservation() {
    const TEST_NAME: &str =
        "production_wait4_reaps_zombie_while_sibling_fork_holds_birth_reservation";
    if !in_bounded_child(TEST_NAME, Duration::from_secs(30)) {
        return;
    }
    let elf = kvm_pool_fixture::assemble_fixture("native_wait_birth_contention.S", &[]);
    let outcome = run_instrumented_pool_fixture(&elf, 128);
    assert_eq!(
        outcome.run.exit_code, 7,
        "worker wait4 under a held birth reservation (100 + n reports errno n, \
         111 = EAGAIN): {:?}",
        outcome.run
    );
    assert_eq!(outcome.run.terminating_signal, None);
}

/// #2306 on x86 CPL0: the interleavings four host CPU hogs produce in the
/// witness above, made deterministic. The other CPU is woken from its idle
/// sleep and its scan for work held for 20 ms, so this CPU's migrations
/// find no idle CPU. The preempted leader (this CPU's home thread, which no
/// other CPU may take) waits here behind the worker polling for the held
/// fork until the worker's slice ends; then the worker waits here behind
/// the leader, whose held fork spins on this CPU, until the other CPU's
/// idle scan takes it from this CPU's queue. Without the slice nothing
/// preempts the poller; without the stealing scan the other CPU sleeps
/// past the worker. Either way the bounded child times out.
#[test]
fn production_leader_queued_behind_a_polling_worker_runs_when_its_slice_ends() {
    bounded_contention_witness(
        "production_leader_queued_behind_a_polling_worker_runs_when_its_slice_ends",
        "native_wait_birth_contention.S",
        &["-DHOLD_PEER_SCAN=1"],
        "held fork with the leader queued behind its polling worker",
    );
}

/// #3053 on x86 CPL0, deterministically: the peer CPU's production idle
/// pass is stopped right after it read its conditions; this CPU arms the
/// peer's scan hold (the condition, then its reschedule vector), and the
/// peer goes on only once that vector is pending in its IRR. The vector is
/// the hold's only wake. A pass that drained vectors after its reads
/// consumed it and slept past the hold (the bounded child reaches its
/// bound); a pass that drains first
/// still has it pending at HLT, and its next pass takes the hold. Exit 91:
/// the ordered pass did not run, so nothing was proven.
#[test]
fn production_idle_pass_publication_after_its_read_still_wakes_it() {
    bounded_contention_witness(
        "production_idle_pass_publication_after_its_read_still_wakes_it",
        "native_idle_peer_wake.S",
        &["-DAFTER_IDLE_READ=1"],
        "a scan hold published after the peer's idle read",
    );
}

/// #3136 on x86 CPL0: the idle-read witness above, with the peer parked
/// past its final idle recheck so the arming vector ends its sleep, and the
/// arming CPU held between its reschedule send and the end of its arming
/// until the pass that vector woke has found the arming incomplete (a
/// loaded host descheduling the arming vCPU at the send's exit). That pass
/// took the only vector, so it must stop at its ordering point anyway. One
/// that went on and slept has nothing left to wake it, and the bounded
/// child reaches its bound with the peer IdleWfi and no kick pending.
#[test]
fn production_idle_order_armed_after_its_vector_was_taken_still_stops_the_peer() {
    bounded_contention_witness(
        "production_idle_order_armed_after_its_vector_was_taken_still_stops_the_peer",
        "native_idle_peer_wake.S",
        &["-DLATE_ARM=1"],
        "an idle ordering point armed after the peer took its vector",
    );
}

/// #3053 on x86 CPL0, deterministically: the peer CPU is stopped once its
/// slot is published IdleWfi, right before HLT, and this CPU publishes host
/// work on the peer's task with no vector, as the host does for a CPU
/// stopped in a crossing. Only the durable word announces it. An idle path
/// that sleeps without rechecking it never rings the host (the bounded
/// child reaches its bound); one
/// that rechecks the durable wake words before HLT settles it.
#[test]
fn production_idle_host_work_published_before_hlt_is_settled() {
    bounded_contention_witness(
        "production_idle_host_work_published_before_hlt_is_settled",
        "native_idle_peer_wake.S",
        &["-DBEFORE_IDLE_HLT=1"],
        "host work published on the peer before its HLT",
    );
}

/// #3083 on x86 CPL0: the idle-read witness above, with the scan hold's
/// reschedule IPI finding this CPU's ICR busy once (by injection). A busy
/// ICR is contention, never fatal: the IPI is owed by this CPU and resent
/// at its next delivery point, the hold's own return to user, and the peer
/// goes on only once that resent vector is pending in its IRR. A send that
/// made the busy ICR fatal ends the run with a CPL0 fatal exit; one that
/// dropped it leaves the peer asleep (the bounded child reaches its
/// bound). Exit 93: the hold was taken
/// without exactly one busy send and one resend.
#[test]
fn production_resched_ipi_busy_once_is_resent_at_the_next_delivery_point() {
    bounded_contention_witness(
        "production_resched_ipi_busy_once_is_resent_at_the_next_delivery_point",
        "native_idle_peer_wake.S",
        &["-DBUSY_RESCHED=1"],
        "a scan hold whose reschedule IPI found the ICR busy once",
    );
}

/// #3083 on x86 CPL0: as above, but the IPI's resend at the hold's return
/// to user finds the ICR busy too, and the sender then runs a syscall-free
/// user loop, so that return is its last delivery point. It must wait for
/// its own ICR to go idle there and send; an owed IPI left for a later
/// syscall leaves the peer asleep through the loop and the census short
/// (exit 93: not two busy sends, one resend and one idle-ICR wait).
#[test]
fn production_resched_ipi_busy_at_the_last_return_to_user_is_sent_before_it() {
    bounded_contention_witness(
        "production_resched_ipi_busy_at_the_last_return_to_user_is_sent_before_it",
        "native_idle_peer_wake.S",
        &["-DLAST_RETURN=1"],
        "a scan hold whose IPI found the ICR busy through its last return to user",
    );
}

/// #3083 on x86 CPL0: the last-return witness, with the vCPU stalled past
/// the last-chance wait's bound before its first poll (a host
/// descheduling it) while the ICR recovers. The bound measures the APIC,
/// not the host's scheduling: the poll reads idle and the resend goes out,
/// never a false `ApicFault`.
#[test]
fn production_resched_ipi_busy_across_a_stalled_last_chance_wait_is_sent() {
    bounded_contention_witness(
        "production_resched_ipi_busy_across_a_stalled_last_chance_wait_is_sent",
        "native_idle_peer_wake.S",
        &["-DLAST_RETURN_STALLED=1"],
        "a last-chance wait stalled past its bound while the ICR recovered",
    );
}

/// #3083 on x86 CPL0: the last-return witness, with the vCPU stalled past
/// the last-chance bound right after a poll read the ICR busy (a host
/// descheduling it), while the ICR recovers. A busy result read inside the
/// bound is not a broken APIC once time has passed: the next poll reads
/// idle and the resend goes out, never a false `ApicFault`.
#[test]
fn production_resched_ipi_stale_busy_poll_after_a_stall_is_not_fatal() {
    bounded_contention_witness(
        "production_resched_ipi_stale_busy_poll_after_a_stall_is_not_fatal",
        "native_idle_peer_wake.S",
        &["-DLAST_RETURN_STALLED_AFTER_POLL=1"],
        "a last-chance wait stalled past its bound after a busy poll",
    );
}

/// #3083 on x86 CPL0: as above, but the stall comes right after a resend
/// at the last return found the ICR busy (the third busy send), and no
/// poll reads busy. That refusal started inside the bound: the next
/// resend goes out, never a false `ApicFault`.
#[test]
fn production_resched_ipi_stale_refused_resend_after_a_stall_is_not_fatal() {
    bounded_contention_witness(
        "production_resched_ipi_stale_refused_resend_after_a_stall_is_not_fatal",
        "native_idle_peer_wake.S",
        &["-DLAST_RETURN_STALLED_AFTER_SEND=1"],
        "a last-chance wait stalled past its bound after a refused resend",
    );
}

/// #3083 on x86 CPL0: the last-return witness above, with a local APIC
/// whose sends always find the ICR busy while its polls read it idle. The
/// last-chance wait's bound must hold across retries that send nothing:
/// the run ends with a CPL0 fatal at the wait, never a loop past the
/// child's bound.
#[test]
fn production_resched_ipi_never_accepted_at_the_last_return_is_fatal() {
    const TEST_NAME: &str = "production_resched_ipi_never_accepted_at_the_last_return_is_fatal";
    if !in_bounded_child(TEST_NAME, Duration::from_secs(20)) {
        return;
    }
    let elf = kvm_pool_fixture::assemble_fixture("native_idle_peer_wake.S", &["-DICR_FLAPPING=1"]);
    let Err(failure) = kvm_pool_fixture::try_run_instrumented_pool_fixture(&elf, 128) else {
        panic!("a local APIC that never accepts its send must end the run");
    };
    let message = format!("{failure:?}");
    assert!(
        message.contains("CPL0 fatal exit at src/isa/x86/interrupt.rs:")
            && message.contains("ApicFault::IcrNeverAccepted at Syscall"),
        "expected the bounded ICR wait's fatal, got {message}"
    );
}

/// #3129 P0 1 on x86 CPL0: the last-return witness with two owed
/// destinations, the peer and this CPU's own slot (a self-kick that found
/// the ICR busy; the pool has two vCPUs, so the sender's own slot is the
/// second destination). The return's resend pass sends the first after a
/// stall past the bound (a host descheduling the vCPU), and the second
/// finds the ICR busy with that fresh IPI. That busy result started after
/// an accepted send: judged by a clock read before the pass, the next busy
/// poll takes a false `ApicFault`. Exit 93: the census is not two busy
/// sends, two resends, one transition and one stall at the syscall's own
/// return.
#[test]
fn production_resched_ipi_two_owed_busy_after_a_stalled_accepted_send_is_not_fatal() {
    bounded_contention_witness(
        "production_resched_ipi_two_owed_busy_after_a_stalled_accepted_send_is_not_fatal",
        "native_idle_peer_wake.S",
        &["-DTWO_OWED_STALLED=1"],
        "two owed IPIs, the second busy after a stalled accepted send",
    );
}

/// #3129 P0 2 on x86 CPL0: a reschedule owed when the sender's task parks,
/// so its next delivery point is the idle pass and no return to user comes
/// after it, with an ICR that stays busy. The idle sender must not spin
/// outside HLT forever: its bound holds across idle passes, and the run
/// ends with the sited fatal at the idle pass. An unbounded idle resend
/// runs past the child's bound.
#[test]
fn production_resched_ipi_owed_by_an_idle_sender_with_a_stuck_icr_is_fatal() {
    const TEST_NAME: &str =
        "production_resched_ipi_owed_by_an_idle_sender_with_a_stuck_icr_is_fatal";
    if !in_bounded_child(TEST_NAME, Duration::from_secs(20)) {
        return;
    }
    let elf = kvm_pool_fixture::assemble_fixture("native_idle_peer_wake.S", &["-DIDLE_OWED=1"]);
    let Err(failure) = kvm_pool_fixture::try_run_instrumented_pool_fixture(&elf, 128) else {
        panic!("an idle sender whose ICR never goes idle must end the run");
    };
    let message = format!("{failure:?}");
    assert!(
        message.contains("CPL0 fatal exit at src/isa/x86/interrupt.rs:")
            && message.contains("ApicFault::IcrNeverAccepted at Idle"),
        "expected the idle pass's bounded ICR fatal, got {message}"
    );
}

/// #3083 item 2 (#3117) on x86 CPL0, deterministically: the other CPU's
/// production idle scans meet this CPU's busy run-queue lock, with a worker
/// queued behind it. The lock is released only once that CPU is IdleWfi
/// past its final recheck of the durable wake words, so only a vector can
/// wake it, and this CPU then waits in its syscall with interrupts masked
/// (resending any IPI its busy ICR left owed), so nothing else can hand the
/// worker over. The release must owe the enrolled scan a pass, this CPU's
/// venue must send it to that CPU, and its next scan must steal the worker,
/// which then runs there. A release that owes nothing, or sends no vector,
/// leaves the other CPU asleep past the worker: the bounded child reaches
/// its bound. The wait is on the worker's own record leaving this CPU's
/// queue, never on a zone-wide steal count another thread's steal could
/// already have moved. Exit 95: the scans never enrolled on the busy lock,
/// so nothing was proven; 96: the release owed that CPU no pass; 97: the
/// worker was not queued on this CPU at the hold.
#[test]
fn production_idle_scan_on_a_busy_victim_lock_is_woken_by_its_release() {
    bounded_contention_witness(
        "production_idle_scan_on_a_busy_victim_lock_is_woken_by_its_release",
        "native_busy_victim_steal.S",
        &[],
        "idle scan on a busy victim run-queue lock, released after its pre-HLT recheck",
    );
}

/// #2321 on x86 CPL0: blocking wait4 on a production fork child that is
/// already a zombie, with the pre-reap status copy contended once. An editor
/// holder parks the caller once on the existing owner wait; a Busy copy is
/// not-now. Either way the caller then reaps the child with its status,
/// exactly once, never EFAULT (114) or EAGAIN (111).
#[test]
fn production_wait4_status_editor_busy_once_parks_then_reaps() {
    instrumented_wait4_output_witness(
        "production_wait4_status_editor_busy_once_parks_then_reaps",
        &["-DWAIT_STATUS=1", "-DWAIT_EDITOR=1"],
    );
}

/// #3532 on x86 CPL0: as above, with the child's CPU running its scheduler
/// entry after the child's exit inside the parent's park window: after the
/// parent's owner wait parks, before the parent's own scheduler entry (on a
/// loaded KVM host, while the parent rings its work doorbell). The editor
/// holder's release belongs to the parked waiter: a peer entry that takes it
/// publishes it on the child's MM, and the parent stays parked on its own
/// MM's editor lane until the bound. Exit 80 + s: the ordering ended in
/// state s, not 4 (the peer entry passed inside the window); a child entry
/// that is never held leaves the parent waiting for it until the bound.
#[test]
fn production_wait4_status_editor_release_survives_a_peer_scheduler_entry() {
    instrumented_wait4_output_witness(
        "production_wait4_status_editor_release_survives_a_peer_scheduler_entry",
        &["-DWAIT_STATUS=1", "-DWAIT_EDITOR=1", "-DWAIT_PEER_ENTRY=1"],
    );
}

#[test]
fn production_wait4_status_copy_busy_once_then_reaps() {
    instrumented_wait4_output_witness(
        "production_wait4_status_copy_busy_once_then_reaps",
        &["-DWAIT_STATUS=1", "-DWAIT_BUSY=1"],
    );
}

/// #2321 on x86 CPL0: as above with the post-reap rusage copy contended once.
/// The child is already consumed, so the answer (pid and accounting) stays
/// retained and is written after the contention; the Busy census requires
/// one refusal and one owned rerun, which a replayed wait4 cannot produce.
#[test]
fn production_wait4_rusage_editor_busy_once_parks_then_writes() {
    instrumented_wait4_output_witness(
        "production_wait4_rusage_editor_busy_once_parks_then_writes",
        &["-DWAIT_RUSAGE=1", "-DWAIT_EDITOR=1"],
    );
}

#[test]
fn production_wait4_rusage_copy_busy_once_retains_the_reaped_answer() {
    instrumented_wait4_output_witness(
        "production_wait4_rusage_copy_busy_once_retains_the_reaped_answer",
        &["-DWAIT_RUSAGE=1", "-DWAIT_BUSY=1"],
    );
}

fn instrumented_wait4_output_witness(test: &str, flags: &[&str]) {
    bounded_contention_witness(
        test,
        "native_wait4_output_contention.S",
        flags,
        "wait4 output contention",
    );
}

/// Known answer for the bounded child harness (#3053): a child whose only
/// thread parks for good in `FUTEX_WAIT` reaches its bound, and the parent's
/// capture through the child's run-scoped debug endpoint names that park,
/// with its saved syscall number, before the child is killed.
#[test]
fn bounded_child_captures_the_zone_of_a_child_parked_at_its_bound() {
    let child = run_bounded_child(PARKED_CHILD, Duration::from_secs(10));
    assert!(child.status.is_none(), "the parked child exited: {child}");
    let Some(Ok(report)) = &child.capture else {
        panic!("no zone capture at the bound: {child}");
    };
    assert!(
        report.contains(&format!("run: {}\n", child.run_id)),
        "the capture is not the child's run: {child}"
    );
    assert!(
        report.contains("saved_nr=202 "),
        "the census names no parked futex wait: {child}"
    );
    assert!(
        child
            .post_mortem
            .as_ref()
            .is_some_and(|path| path.is_file()),
        "the post-mortem was not kept: {child}"
    );
}

const PARKED_CHILD: &str = "bounded_child_parked_fixture";

/// The child of the known answer above: its one thread waits forever on a
/// private futex word nobody wakes. A no-op unless that harness runs it.
#[test]
fn bounded_child_parked_fixture() {
    if !is_bounded_child(PARKED_CHILD) {
        return;
    }
    let asm = r#"
.global _start
.text
_start:
    sub $16, %rsp
    movl $0, (%rsp)
1:
    /* futex(&word, FUTEX_WAIT_PRIVATE, 0, NULL) */
    mov %rsp, %rdi
    mov $128, %esi
    xor %edx, %edx
    xor %r10d, %r10d
    mov $202, %eax
    syscall
    jmp 1b
"#;
    let dir = tempfile::tempdir().expect("tempdir for the parked child");
    let src = dir.path().join("parked.S");
    let out = dir.path().join("parked");
    std::fs::write(&src, asm).expect("write parked.S");
    let compiled = std::process::Command::new("timeout")
        .args([
            "10",
            "cc",
            "-nostdlib",
            "-static",
            "-no-pie",
            "-Wl,--build-id=none",
        ])
        .arg(&src)
        .arg("-o")
        .arg(&out)
        .output()
        .expect("compile the parked child");
    assert!(
        compiled.status.success(),
        "assemble failed: {}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let elf = std::fs::read(&out).expect("read the parked child ELF");
    let outcome = run_pool_fixture(&elf, 64);
    panic!("the parked child returned: {:?}", outcome.run);
}

/// Run one contention fixture in a bounded child test process: a lost wake
/// must fail, never hang CI. Exit 7 is success; 100 + n is errno n.
fn bounded_contention_witness(test: &str, fixture: &str, flags: &[&str], what: &str) {
    if !in_bounded_child(test, Duration::from_secs(20)) {
        return;
    }
    let elf = kvm_pool_fixture::assemble_fixture(fixture, flags);
    let outcome = run_instrumented_pool_fixture(&elf, 128);
    assert_eq!(
        outcome.run.exit_code, 7,
        "{what} (100 + n is errno n; 90..96 a wrong answer): {:?}",
        outcome.run
    );
    assert_eq!(outcome.run.terminating_signal, None);
    assert!(outcome.run.stdout.is_empty());
}

/// #2306 on x86 CPL0: the parent's space editor is held once when a
/// production fork prepares its child MM. The fork keeps its syscall and
/// reruns after the carrier settles: the parent gets the child's pid and
/// reaps it, never EAGAIN (111).
#[test]
fn production_fork_editor_busy_once_then_forks() {
    bounded_contention_witness(
        "production_fork_editor_busy_once_then_forks",
        "native_not_now_contention.S",
        &["-DFORK_EDITOR=1"],
        "fork preparation contention",
    );
}

/// #2306 on x86 CPL0: the reservation root is held once while a production
/// fork counts the parent's mappings. That acquisition is Busy, not a fault:
/// fork keeps its syscall, reruns, and the parent gets the child's pid and
/// reaps it, never EFAULT (114) or EAGAIN (111).
#[test]
fn production_fork_census_root_busy_once_then_forks() {
    bounded_contention_witness(
        "production_fork_census_root_busy_once_then_forks",
        "native_not_now_contention.S",
        &["-DFORK_CENSUS_ROOT=1"],
        "fork mapping-census root contention",
    );
}

/// #2306 on x86 CPL0: as above with the root held once while the fork
/// commits the child's MM. The prepared child is aborted and the fork
/// reruns to success, never EFAULT (114).
#[test]
fn production_fork_commit_root_busy_once_then_forks() {
    bounded_contention_witness(
        "production_fork_commit_root_busy_once_then_forks",
        "native_not_now_contention.S",
        &["-DFORK_COMMIT_ROOT=1"],
        "fork child-commit root contention",
    );
}

/// #3250 on x86 CPL0: the parent's reservation root is held once at child
/// commit, forcing `fork_publish` into `abort_mm`, and a real peer `SpaceEditor`
/// is held on the parent across that `abort_mm`. Contention at abort must keep
/// the prepared child owed on the parent and rerun through `run_owed_fork_abort`
/// once the editor releases, then fork to exit 7 — never `quarantine_prepared`
/// (`fatal_boot`).
#[test]
fn production_fork_commit_and_abort_editor_busy_once_then_forks() {
    bounded_contention_witness(
        "production_fork_commit_and_abort_editor_busy_once_then_forks",
        "native_not_now_contention.S",
        &["-DFORK_COMMIT_AND_ABORT_EDITOR=1"],
        "fork commit root + abort editor contention",
    );
}

/// #2306 on x86 CPL0: waitid(WNOHANG) with a live production fork child.
/// Its empty siginfo copy is Busy once; nothing was consumed, so the call
/// reruns and answers 0 with the zeroed siginfo, never EAGAIN (111).
#[test]
fn production_waitid_nohang_siginfo_busy_once_returns_zero() {
    bounded_contention_witness(
        "production_waitid_nohang_siginfo_busy_once_returns_zero",
        "native_not_now_contention.S",
        &["-DWAITID_BUSY=1"],
        "waitid WNOHANG siginfo contention",
    );
}

/// #2306 on x86 CPL0: a production fork with CLONE_CHILD_SETTID whose tid
/// store in the child is Busy once before the child's first instruction.
/// The store stays pending and the child finds its tid stored; it was
/// silently dropped before.
#[test]
fn production_clone_settid_busy_once_then_stores() {
    bounded_contention_witness(
        "production_clone_settid_busy_once_then_stores",
        "native_not_now_contention.S",
        &["-DSETTID_BUSY=1"],
        "CLONE_CHILD_SETTID contention",
    );
}

/// #2416, the x86 counterpart of #2342's
/// `arm_native_fork_child_pre_park_supply_restarts_svc`: a production fork
/// child's getrandom into a COW page finds its space editor held, and the
/// holder releases it before the child enrolls on the owner wait. The
/// pre-park supply settles inline, so `begin_entropy_call` returns
/// `RetrySyscall` to the CPL0 entry, which must re-enter the `syscall` with
/// its arguments: getrandom then returns 8 and the child exits 7.
#[test]
fn production_child_getrandom_owner_wait_settled_before_park_restarts_syscall() {
    bounded_contention_witness(
        "production_child_getrandom_owner_wait_settled_before_park_restarts_syscall",
        "native_not_now_contention.S",
        &["-DENTROPY_SETTLED_BEFORE_PARK=1"],
        "getrandom owner wait settled before its park",
    );
}

/// #2242: the leader's fork holds its process's birth reservation
/// (`reserve_birth`, held by the fixture image at MM preparation) while the
/// worker thread on the other CPU forks too, as Go's concurrent `fork/exec`
/// does. Contention is "not now": the worker parks on the reservation's
/// release and reruns its fork, never failing with -EAGAIN (111). The
/// worker's park releases the held fork; on a failed fork the worker
/// releases it.
#[test]
fn production_fork_waits_while_sibling_fork_holds_birth_reservation() {
    bounded_contention_witness(
        "production_fork_waits_while_sibling_fork_holds_birth_reservation",
        "native_fork_birth_contention.S",
        &[],
        "worker fork under a held birth reservation",
    );
}

/// #2581: the leader's fork is held after its parent root is published
/// fork-pending and write-protected, before its commit, while the worker
/// thread on the other CPU writes a page the fork protected, as Go's
/// goroutines do around a `fork/exec`. Contention is "not now": the write
/// parks on the fork publication's release and reruns, never failing with
/// `kernel fault policy refused: reason 9`; it lands in the parent only.
/// The worker's park releases the held fork.
#[test]
fn production_sibling_write_waits_while_fork_publication_is_pending() {
    bounded_contention_witness(
        "production_sibling_write_waits_while_fork_publication_is_pending",
        "native_fork_pending_cow_contention.S",
        &[],
        "sibling write under a pending fork publication",
    );
}

/// #2581: as above, but the worker's write is the first touch of a page
/// nobody mapped before the fork, so it takes the owner's first-touch
/// supply instead of COW. That supply needs the transfer sequence the
/// pending fork owns: the write parks on the fork's release and reruns.
#[test]
fn production_sibling_first_touch_waits_while_fork_publication_is_pending() {
    bounded_contention_witness(
        "production_sibling_first_touch_waits_while_fork_publication_is_pending",
        "native_fork_pending_cow_contention.S",
        &["-DFIRST_TOUCH=1"],
        "sibling first touch under a pending fork publication",
    );
}

fn legacy_syscalls_run(flags: &[&str], expected: &[u8], expected_refusals: &[(usize, u64)]) {
    let work = tempfile::tempdir().expect("legacy syscall test directory");
    std::fs::write(work.path().join("file"), b"file").expect("regular file");
    std::fs::write(work.path().join("created"), b"truncate me").expect("creat target");
    std::os::unix::fs::symlink("file", work.path().join("sym")).expect("symlink");
    let work_path = format!("-DWORK_PATH=\"{}\"", work.path().display());
    let mut defines = vec![work_path.as_str()];
    defines.extend_from_slice(flags);
    let elf = kvm_pool_fixture::assemble_fixture("native_legacy_syscalls.S", &defines);
    let program = carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).expect("ELF");
    let mut dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
    dispatcher.set_fs_backend(Box::new(
        carrick_vfs::fs_backend::HostFsBackend::from_path(std::path::Path::new("/"))
            .expect("host filesystem"),
    ));
    let outcome =
        kvm_pool_fixture::try_run_program_with_dispatcher(&program, 128, 1, |_| {}, dispatcher)
            .map_err(|failure| failure.error)
            .expect("legacy syscall production runtime");
    assert!(!outcome.run.trap_limit_hit, "{:?}", outcome.run);
    let counters = outcome
        .physical
        .syscall_counters()
        .expect("stopped counters");
    // Totals across venues: which venue counts a refusal is not the claim.
    let refused = kvm_pool_fixture::refusal_count::refusal_totals(&counters);
    assert_eq!(
        (
            outcome.run.exit_code,
            outcome.run.stdout.as_slice(),
            refused.as_slice()
        ),
        (0, expected, expected_refusals),
        "(exit, syscall results, counted refusals)"
    );
    if flags.contains(&"-DNAMESPACE") {
        assert_eq!(
            std::fs::read_link(work.path().join("new-sym")).unwrap(),
            std::path::Path::new("file")
        );
        if flags.contains(&"-DCHILD") {
            assert!(!work.path().join("fifo").exists());
            assert!(!work.path().join("fifo-at").exists());
        } else {
            use std::os::unix::fs::FileTypeExt;
            assert!(
                std::fs::metadata(work.path().join("fifo"))
                    .unwrap()
                    .file_type()
                    .is_fifo()
            );
        }
        for removed in ["dir", "hard", "moved"] {
            assert!(!work.path().join(removed).exists(), "{removed}");
        }
    } else if !flags.contains(&"-DIPC") {
        assert_eq!(
            std::fs::metadata(work.path().join("created"))
                .unwrap()
                .len(),
            0
        );
    }
}

#[test]
fn serial_host_root_legacy_namespace_syscalls_match_linux() {
    legacy_syscalls_run(&["-DNAMESPACE"], &[0, 0, 0, 0, 0, 0, 4, 0], &[]);
}

#[test]
fn serial_host_fork_child_legacy_namespace_syscalls_use_canonical_owners() {
    // Legacy readlink (89) and readlinkat (267) are both served by the
    // canonical readlinkat owner (4 bytes of "file", no refusal of either
    // kind); the mknod owners still refuse their child calls.
    legacy_syscalls_run(
        &["-DNAMESPACE", "-DCHILD"],
        &[0, 0, 0, 0, 0, 0, 4, 4, 38, 38],
        &[(133, 1), (259, 1)],
    );
}

#[test]
fn serial_host_root_legacy_metadata_syscalls_match_linux() {
    legacy_syscalls_run(&[], &[40, 20, 0, 0, 0, 8, 0, 10, 0], &[]);
}

#[test]
fn serial_host_fork_child_legacy_metadata_syscalls_match_linux() {
    legacy_syscalls_run(&["-DCHILD"], &[40, 20, 0, 0, 0, 8, 0, 10, 0], &[]);
}

#[test]
fn serial_host_root_legacy_ipc_syscalls_match_linux() {
    legacy_syscalls_run(&["-DIPC"], &[0, b'f', 3], &[]);
}

#[test]
fn serial_host_fork_child_legacy_ipc_syscalls_match_linux() {
    legacy_syscalls_run(&["-DIPC", "-DCHILD"], &[0, b'f', 3], &[]);
}

/// #2579: two live threads on two CPUs fault in one 2 MiB grant window. The
/// loser's owner-selected window is already prepared and submitted by the
/// carrier when its serve meets the editor held (Busy). It must settle that
/// window before it parks: the loser then faults again on the same CPU, on
/// an unserved page of the same window, and both accesses must succeed with
/// no `Unresolved` fault and no carrier fatal (`owner grant refused`).
#[test]
fn two_live_threads_selected_window_busy_loser_refaults_and_completes() {
    let elf = kvm_pool_fixture::assemble_fixture("native_selected_busy_loser.S", &[]);
    let outcome = run_instrumented_pool_fixture(&elf, 64);
    assert_eq!(
        outcome.run.exit_code, 7,
        "the Busy loser must settle its submitted window before parking: {:?}",
        outcome.run
    );
    assert_eq!(outcome.run.terminating_signal, None);
    assert_eq!(outcome.physical.refusal_overflow_count().unwrap(), 0);
}

fn compile_static_gas_witness(asm: &str) -> Vec<u8> {
    let dir = tempfile::tempdir().expect("tempdir for x86 gas witness");
    let src = dir.path().join("witness.S");
    let out = dir.path().join("witness");
    std::fs::write(&src, asm).expect("write witness.S");
    let compiled = std::process::Command::new("timeout")
        .args([
            "10",
            "cc",
            "-nostdlib",
            "-static",
            "-no-pie",
            "-Wl,--build-id=none",
        ])
        .arg(&src)
        .arg("-o")
        .arg(&out)
        .output()
        .expect("compile x86 gas witness");
    assert!(
        compiled.status.success(),
        "assemble failed: {}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    std::fs::read(&out).expect("read compiled ELF")
}

/// #2581: a hardware user #PF on the root MM's lazy anonymous mapping must
/// enrol on the admitted MM's release queue when the reservation root or
/// space editor is contended, preserve all user GPRs (including RAX/RCX/R11)
/// and RIP across the park, consume its metadata wait token on resume so a
/// subsequent park on the same thread succeeds, and never fail with
/// `kernel fault policy refused: reason 9`.
#[test]
fn production_root_user_fault_busy_once_parks_and_completes() {
    let asm = r#"
.global _start
.text
_start:
    /* mmap(NULL, 0x400000, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) */
    xor %edi, %edi
    mov $0x400000, %esi
    mov $3, %edx
    mov $0x22, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    test %rax, %rax
    js fail_mmap
    mov %rax, %r12

    /* Baseline park census -> %r13 */
    mov $-493, %rax /* INJECT_WAIT_PARK_CENSUS */
    syscall
    mov %rax, %r13

    /* 1. Arm INJECT_ROOT_BUSY_ONCE (-496) before first-touch #PF on block 0. */
    mov $-496, %rax
    syscall
    test %rax, %rax
    jnz fail_arm_root

    movabs $0x1122334455667788, %rax
    movabs $0x99aabbccddeeff00, %rcx
    movabs $0x13579bdf2468ace0, %r11
    movq $0x5a5a5a5a, (%r12)

    movabs $0x1122334455667788, %rdx
    cmp %rdx, %rax
    jne fail_rax_root
    movabs $0x99aabbccddeeff00, %rdx
    cmp %rdx, %rcx
    jne fail_rcx_root
    movabs $0x13579bdf2468ace0, %rdx
    cmp %rdx, %r11
    jne fail_r11_root
    cmpq $0x5a5a5a5a, (%r12)
    jne fail_val_root

    mov $-493, %rax /* INJECT_WAIT_PARK_CENSUS */
    syscall
    lea 1(%r13), %rdx
    cmp %rdx, %rax
    jne fail_census_root

    /* 2. Arm INJECT_EDITOR_BUSY_ONCE (-495) before first-touch #PF on block 1.
     * Exercises a second fault park on the same thread, proving the first
     * park consumed its metadata operation token.
     */
    mov $-495, %rax
    syscall
    test %rax, %rax
    jnz fail_arm_editor

    movabs $0xfeedfacecafebeef, %rax
    movq $0x6b6b6b6b, 0x200000(%r12)

    movabs $0xfeedfacecafebeef, %rdx
    cmp %rdx, %rax
    jne fail_rax_editor
    cmpq $0x6b6b6b6b, 0x200000(%r12)
    jne fail_val_editor

    mov $-493, %rax /* INJECT_WAIT_PARK_CENSUS */
    syscall
    lea 2(%r13), %rdx
    cmp %rdx, %rax
    jne fail_census_editor

    mov $7, %edi
    jmp die

fail_mmap:          mov $90, %edi; jmp die
fail_arm_root:      mov $91, %edi; jmp die
fail_rax_root:      mov $92, %edi; jmp die
fail_rcx_root:      mov $93, %edi; jmp die
fail_r11_root:      mov $94, %edi; jmp die
fail_val_root:      mov $95, %edi; jmp die
fail_census_root:   mov $96, %edi; jmp die
fail_arm_editor:    mov $97, %edi; jmp die
fail_rax_editor:    mov $98, %edi; jmp die
fail_val_editor:    mov $99, %edi; jmp die
fail_census_editor: mov $100, %edi; jmp die

die:
    mov $231, %eax
    syscall
    ud2
"#;

    let elf = compile_static_gas_witness(asm);
    let outcome = run_instrumented_pool_fixture(&elf, 32);
    assert_eq!(
        outcome.run.exit_code,
        7,
        "root user #PF contention must park once and resume intact: {}",
        String::from_utf8_lossy(&outcome.run.stderr)
    );
    assert_eq!(outcome.run.terminating_signal, None);
    assert_eq!(
        outcome.physical.refusal_overflow_count().unwrap(),
        0,
        "test injection must not enter production refusal accounting"
    );
}

/// #2581: two live threads sharing the root MM concurrently first-touch the
/// same and adjacent anonymous pages across 8 lazy 2 MiB grant blocks, then
/// synchronize via CLONE_CHILD_CLEARTID + futex_wait and exit cleanly.
#[test]
fn two_live_threads_concurrent_root_first_touch_and_futex_complete() {
    let elf = compile_static_gas_witness(TWO_THREAD_ROOT_FIRST_TOUCH);
    let outcome = run_pool_fixture(&elf, 64);
    assert_eq!(
        outcome.run.exit_code, 7,
        "concurrent two-thread root first-touch failed: {:?}",
        outcome.run
    );
    assert_eq!(outcome.run.terminating_signal, None);
}

/// #2941: a native first-touch backing plan takes its own exclusion of the
/// MM under the caller's outer one, and can meet the MM's editor held there
/// (a maintenance borrow admitted under the raised gate, or a refused
/// admission backing out of the editor word). That is contention: the
/// faulting member waits for the editor's release and reruns, never a
/// carrier fatal (`owner COW editor exclusion refused: Busy`). The host seam
/// holds a real maintenance borrow across the next plan's probe and
/// releases it right after, so the run is "Busy once, then success". Run in
/// a child process: the seam is process-global.
#[test]
fn root_first_touch_waits_out_an_editor_held_under_the_backing_plan() {
    const CHILD: &str = "CARRICK_2941_PLAN_EDITOR_CHILD";
    if std::env::var_os(CHILD).is_some() {
        carrick_x86_cpl0_host::cpl0_boot::anonymous_owner::hold_editor_at_next_for_test(
            carrick_x86_cpl0_host::cpl0_boot::anonymous_owner::EditorHoldSite::BackingPlan,
        );
        let elf = compile_static_gas_witness(TWO_THREAD_ROOT_FIRST_TOUCH);
        let outcome = run_pool_fixture(&elf, 64);
        assert_eq!(
            carrick_x86_cpl0_host::cpl0_boot::anonymous_owner::editor_holds_for_test(
                carrick_x86_cpl0_host::cpl0_boot::anonymous_owner::EditorHoldSite::BackingPlan,
            ),
            1,
            "the seam never held a backing plan's editor"
        );
        assert_eq!(
            (outcome.run.exit_code, outcome.run.terminating_signal),
            (7, None),
            "first-touch beside a held plan editor: {:?}",
            outcome.run
        );
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
        .args([
            "--exact",
            "root_first_touch_waits_out_an_editor_held_under_the_backing_plan",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, "1")
        .output()
        .expect("plan-editor child");
    assert!(
        output.status.success(),
        "child failed: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// #2941: a live member's raw `exit` (x86 60) entered while its task owes
/// host work. The shared dispatcher declines it before the lifecycle owner
/// runs; that decline is "not now": the work settles at the member's
/// WORK_PORT boundary and the exit reruns in ring, so the root joins the
/// member through its CLONE_CHILD_CLEARTID word and exits 7. Red on main:
/// the decline forwarded the exit to the carrier, which refuses a member's
/// terminal (`HostTaskContext`) and fails the run. The test image publishes
/// the owed work at the member's exit entry, where a sibling's completion
/// published it in the #2941 flake; dispatch from there is production.
#[test]
fn member_exit_under_owed_host_work_reruns_in_ring() {
    let elf = compile_static_gas_witness(&member_exit_under_owed_work_witness(false));
    let outcome = try_run_instrumented_pool_fixture(&elf, 64).unwrap_or_else(|failure| {
        panic!("member exit under owed work failed the run: {failure:?}")
    });
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (7, None),
        "member exit under owed work: {:?}",
        outcome.run
    );
}

/// #2941: as [`member_exit_under_owed_host_work_reruns_in_ring`], with the
/// member ending the group: its `exit_group(43)` (x86 231) declined for owed
/// work reruns in ring and closes the group with the member's status while
/// the root is still blocked on its join. Only the member's group exit can
/// end the run with 43: had the member's call only ended its own thread,
/// the root's join would return and it would exit 3.
#[test]
fn member_exit_group_under_owed_host_work_reruns_in_ring() {
    let elf = compile_static_gas_witness(&member_exit_under_owed_work_witness(true));
    let outcome = try_run_instrumented_pool_fixture(&elf, 64).unwrap_or_else(|failure| {
        panic!("member exit_group under owed work failed the run: {failure:?}")
    });
    assert_eq!(
        (outcome.run.exit_code, outcome.run.terminating_signal),
        (43, None),
        "member exit_group under owed work must end the group with the member's status: {:?}",
        outcome.run
    );
}

/// The #2941 member-exit fixture. The root clones one member and blocks
/// joining it on its CLONE_CHILD_CLEARTID word. The member arms the test
/// image's owed-work publication for its next exit entry, then raw-exits,
/// or (`group`) ends the group with 43, which ends the root inside its
/// join. After a join returns the root checks that exactly one exit entry
/// consumed the publication (exit 3 otherwise) and exits 7; in the `group`
/// variant a returning join is itself the failure (exit 3). Exit 91: the
/// image refused the arming.
fn member_exit_under_owed_work_witness(group: bool) -> String {
    let member_exit = if group {
        "    mov $43, %edi\n    mov $231, %eax\n    syscall\n"
    } else {
        "    xor %edi, %edi\n    mov $60, %eax\n    syscall\n"
    };
    // In the group variant only the member's exit_group may end the run.
    let after_join = if group { "    jmp 2f\n" } else { "" };
    format!(
        r#"
#define INJECT_OWED_WORK_AT_NEXT_EXIT 0xfffffffffffffe79
#define INJECT_OWED_WORK_AT_EXIT_CENSUS 0xfffffffffffffe7a
.global _start
.text
_start:
    xor %edi, %edi
    mov $0x4000, %esi
    mov $3, %edx
    mov $0x22, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    mov %rax, %r12
    movl $0, 0x3000(%r12)
    /* VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|PARENT_SETTID|CHILD_CLEARTID */
    mov $0x00350f00, %edi
    lea 0x2ff0(%r12), %rsi
    lea 0x3000(%r12), %rdx
    mov %rdx, %r10
    xor %r8d, %r8d
    mov $56, %eax
    syscall
    test %rax, %rax
    jz member
    js failure
join:
    mov 0x3000(%r12), %edx
    test %edx, %edx
    jz joined
    lea 0x3000(%r12), %rdi
    xor %esi, %esi
    xor %r10d, %r10d
    mov $202, %eax
    syscall
    jmp join
joined:
{after_join}    movabs $INJECT_OWED_WORK_AT_EXIT_CENSUS, %rax
    syscall
    cmp $1, %rax
    je 1f
2:  mov $3, %edi
    mov $231, %eax
    syscall
1:  mov $7, %edi
    mov $231, %eax
    syscall
member:
    movabs $INJECT_OWED_WORK_AT_NEXT_EXIT, %rax
    syscall
    test %rax, %rax
    jnz failure
{member_exit}    ud2
failure:
    mov $91, %edi
    mov $231, %eax
    syscall
"#
    )
}

/// The #2581 fixture: two live threads sharing the root MM concurrently
/// first-touch the same and adjacent anonymous pages across 8 lazy 2 MiB
/// grant blocks, then synchronize via CLONE_CHILD_CLEARTID + futex_wait and
/// exit cleanly (exit 7).
const TWO_THREAD_ROOT_FIRST_TOUCH: &str = r#"
.global _start
.text
_start:
    /* Control + worker stack region: 0x4000 bytes RW anonymous. */
    xor %edi, %edi
    mov $0x4000, %esi
    mov $3, %edx
    mov $0x22, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    test %rax, %rax
    js fail_ctrl_mmap
    mov %rax, %r12

    /* Pre-fault control + worker stack pages before starting the race. */
    movq $0, 0x0000(%r12)
    movq $0, 0x1000(%r12)
    movq $0, 0x2000(%r12)
    movq $0, 0x3000(%r12)
    /* Join timeout = { 5, 0 } at 0x20(%r12). */
    movq $5, 0x20(%r12)
    movq $0, 0x28(%r12)

    /* Lazy 16 MiB anonymous arena (8 x 2 MiB grant windows), untouched. */
    xor %edi, %edi
    mov $0x01000000, %esi
    mov $3, %edx
    mov $0x22, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    test %rax, %rax
    js fail_arena_mmap
    mov %rax, %r13

    /* Clone sibling worker thread (CLONE_VM..CLONE_CHILD_CLEARTID|SETTID). */
    mov $0x013d0f00, %edi
    lea 0x3ff0(%r12), %rsi
    mov %r12, %rdx
    mov %r12, %r10
    lea 0x100(%r12), %r8
    mov $56, %eax
    syscall
    test %rax, %rax
    js fail_clone
    jz worker_entry

    /* Synchronize with sibling on barrier at 0x08(%r12) so both CPUs fault together. */
    lock incl 0x08(%r12)
1:
    cmpl $2, 0x08(%r12)
    je 2f
    pause
    jmp 1b
2:
    xor %ecx, %ecx
leader_block_loop:
    cmp $8, %ecx
    je leader_join
    mov %rcx, %rax
    shl $21, %rax
    add %r13, %rax

    /* Shared pages touched concurrently with worker via atomic add. */
    lock addq $1, 0x0000(%rax)
    movq $0xaaaa, 0x1000(%rax)
    lock addq $1, 0x2000(%rax)
    lock addq $1, 0x4000(%rax)
    movq $0xaaaa, 0x5000(%rax)
    lock addq $1, 0x6000(%rax)

    inc %ecx
    jmp leader_block_loop

leader_join:
    mov (%r12), %edx
    test %edx, %edx
    jz verify_arena
    mov %r12, %rdi
    xor %esi, %esi /* FUTEX_WAIT */
    lea 0x20(%r12), %r10
    mov $202, %eax
    syscall
    cmp $-110, %rax
    je fail_join_timeout
    jmp leader_join

verify_arena:
    cmpq $77, 0x10(%r12)
    jne fail_worker_status

    xor %ecx, %ecx
verify_loop:
    cmp $8, %ecx
    je success
    mov %rcx, %rax
    shl $21, %rax
    add %r13, %rax

    cmpq $0x10001, 0x0000(%rax)
    jne fail_verify_shared
    cmpq $0xaaaa, 0x1000(%rax)
    jne fail_verify_leader
    cmpq $0x10001, 0x2000(%rax)
    jne fail_verify_shared
    cmpq $0xbbbb, 0x3000(%rax)
    jne fail_verify_worker
    cmpq $0x10001, 0x4000(%rax)
    jne fail_verify_shared
    cmpq $0xaaaa, 0x5000(%rax)
    jne fail_verify_leader
    cmpq $0x10001, 0x6000(%rax)
    jne fail_verify_shared
    cmpq $0xbbbb, 0x7000(%rax)
    jne fail_verify_worker

    inc %ecx
    jmp verify_loop

success:
    mov $7, %edi
    jmp die

worker_entry:
    lock incl 0x08(%r12)
3:
    cmpl $2, 0x08(%r12)
    je 4f
    pause
    jmp 3b
4:
    xor %ecx, %ecx
worker_block_loop:
    cmp $8, %ecx
    je worker_done
    mov %rcx, %rax
    shl $21, %rax
    add %r13, %rax

    lock addq $0x10000, 0x0000(%rax)
    lock addq $0x10000, 0x2000(%rax)
    movq $0xbbbb, 0x3000(%rax)
    lock addq $0x10000, 0x4000(%rax)
    lock addq $0x10000, 0x6000(%rax)
    movq $0xbbbb, 0x7000(%rax)

    inc %ecx
    jmp worker_block_loop

worker_done:
    movq $77, 0x10(%r12)
    xor %edi, %edi
    mov $60, %eax /* raw SYS_exit on non-last thread */
    syscall
    ud2

fail_ctrl_mmap:     mov $81, %edi; jmp die
fail_arena_mmap:    mov $82, %edi; jmp die
fail_clone:         mov $83, %edi; jmp die
fail_join_timeout:  mov $84, %edi; jmp die
fail_worker_status: mov $85, %edi; jmp die
fail_verify_shared: mov $86, %edi; jmp die
fail_verify_leader: mov $87, %edi; jmp die
fail_verify_worker: mov $88, %edi; jmp die

die:
    mov $231, %eax
    syscall
    ud2
"#;

/// #2581: a fault doorbell raised on the idle CPL0 peer (CPU 1) while CPU 0 is
/// parked in guest wait must capture the 15-word `FaultDoorbellRecord` and
/// publish `InitialProcessExit::Fault` rather than failing with
/// `idle CPL0 peer needs a host task handback: FaultDoorbellWord(...)`.
#[test]
fn idle_peer_user_fault_doorbell_publishes_fault_record() {
    let asm = r#"
.global _start
.text
_start:
    xor %edi, %edi
    mov $0x3000, %esi
    mov $3, %edx
    mov $0x22, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    test %rax, %rax
    js fail_mmap
    mov %rax, %r12

    movq $0, 0x0000(%r12)
    movq $0, 0x1000(%r12)
    movq $0, 0x2000(%r12)
    movq $5, 0x20(%r12)
    movq $0, 0x28(%r12)

    /* Clone sibling thread onto idle peer (CPU 1). */
    mov $0x013d0f00, %edi
    lea 0x2ff0(%r12), %rsi
    mov %r12, %rdx
    mov %r12, %r10
    lea 0x100(%r12), %r8
    mov $56, %eax
    syscall
    test %rax, %rax
    js fail_clone
    jz sibling_fault

    /* Park leader on CPU 0 in FUTEX_WAIT so sibling runs on idle peer CPU 1. */
1:
    mov (%r12), %edx
    test %edx, %edx
    jz fail_joined
    mov %r12, %rdi
    xor %esi, %esi
    lea 0x20(%r12), %r10
    mov $202, %eax
    syscall
    jmp 1b

sibling_fault:
    /* Trigger hardware #UD (vector 6 -> FAULT_DOORBELL_PORT) on idle peer. */
    ud2

fail_mmap:   mov $91, %edi; jmp die
fail_clone:  mov $92, %edi; jmp die
fail_joined: mov $93, %edi; jmp die
die:
    mov $231, %eax
    syscall
    ud2
"#;

    let elf = compile_static_gas_witness(asm);
    let outcome = run_pool_fixture(&elf, 32);
    assert_eq!(outcome.run.terminating_signal, Some(libc::SIGILL));
    assert_eq!(outcome.run.exit_code, 128 + libc::SIGILL);
    let record = outcome
        .fault_record
        .expect("idle peer fault doorbell must publish FaultDoorbellRecord");
    assert_eq!(record.vector, 6);
    assert_eq!(record.cs & 3, 3);
}

/// #4076: exercise a thread sibling with inherited CPU 1 affinity. A
/// same-MM sibling can be switched onto a loaded seat. The fork witness
/// below exercises the idle peer with an independent address space.
#[test]
fn idle_seat_user_fault_doorbell_publishes_fault_record() {
    let asm = r#"
.global _start
.text
_start:
    xor %edi, %edi
    mov $0x3000, %esi
    mov $3, %edx
    mov $0x22, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    test %rax, %rax
    js fail_mmap
    mov %rax, %r12

    movq $0, 0x0000(%r12)
    movq $0, 0x1000(%r12)
    movq $0, 0x2000(%r12)
    movq $5, 0x20(%r12)
    movq $0, 0x28(%r12)

    /* The sibling inherits affinity 2: EL1 queues it only on CPU 1. */
    mov $0x013d0f00, %edi
    lea 0x2ff0(%r12), %rsi
    mov %r12, %rdx
    mov %r12, %r10
    lea 0x100(%r12), %r8
    mov $56, %eax
    syscall
    test %rax, %rax
    js fail_clone
    jz sibling_fault

    /* Park the root, so the sibling's fault ends the run. */
1:
    mov (%r12), %edx
    test %edx, %edx
    jz fail_joined
    mov %r12, %rdi
    xor %esi, %esi
    lea 0x20(%r12), %r10
    mov $202, %eax
    syscall
    jmp 1b

sibling_fault:
    /* #UD (vector 6 -> FAULT_DOORBELL_PORT) on the sibling, with a
     * high-bit, asymmetric rax the record must carry whole. */
    movabs $0x8badf00d40760002, %rax
    ud2

fail_mmap:   mov $91, %edi; jmp die
fail_clone:  mov $92, %edi; jmp die
fail_joined: mov $93, %edi; jmp die
die:
    mov $231, %eax
    syscall
    ud2
"#;
    let elf = compile_static_gas_witness(asm);
    let program = carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).expect("ELF program");
    let outcome = kvm_pool_fixture::try_run_program_with_root_affinity(&program, 32, 2, |_| {})
        .expect("idle seat fault run");
    assert_eq!(outcome.run.terminating_signal, Some(libc::SIGILL));
    assert_eq!(outcome.run.exit_code, 128 + libc::SIGILL);
    let record = outcome
        .fault_record
        .expect("idle seat fault doorbell must publish FaultDoorbellRecord");
    assert_eq!(record.vector, 6);
    assert_eq!(record.cs & 3, 3);
    // Keep the sibling's register intact across all record-word entries.
    assert_eq!(record.saved_rax, 0x8bad_f00d_4076_0002);
}

/// A forked child inherits CPU 1 while the loaded parent waits for it.
/// Unlike a thread clone it has its own MM, so it cannot resume as a
/// switched member of the parent's loaded space.
#[test]
fn idle_child_user_fault_doorbell_publishes_fault_record() {
    let asm = r#"
.global _start
.text
_start:
    mov $57, %eax
    syscall
    test %eax, %eax
    js fail
    jz child
    mov %eax, %edi
    lea status(%rip), %rsi
    xor %edx, %edx
    xor %r10d, %r10d
    mov $61, %eax
    syscall
fail:
    mov $94, %edi
    mov $231, %eax
    syscall
    ud2
child:
    movabs $0x9badf00d40760003, %rax
    ud2
.section .bss
.balign 4
status: .space 4
"#;
    let elf = compile_static_gas_witness(asm);
    let program = carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).expect("ELF program");
    let outcome = kvm_pool_fixture::try_run_program_with_root_affinity(&program, 32, 2, |_| {})
        .expect("idle child fault run");
    assert_eq!(outcome.run.terminating_signal, Some(libc::SIGILL));
    assert_eq!(outcome.run.exit_code, 128 + libc::SIGILL);
    let record = outcome.fault_record.expect("idle child fault record");
    assert_eq!(record.vector, 6);
    assert_eq!(record.cs & 3, 3);
    assert_eq!(record.saved_rax, 0x9bad_f00d_4076_0003);
}

/// #4057: the loaded seat's half of the one fault-record arm. The root may
/// run only on CPU 0 (affinity 1), the executor's claimed and loaded seat,
/// and raises #UD there before any syscall, so its fault doorbell stops a
/// loaded CPU and the record is captured by re-entering that loaded task.
/// The idle peer's half is `idle_child_user_fault_doorbell_publishes_fault_record`.
#[test]
fn loaded_seat_user_fault_doorbell_publishes_fault_record() {
    let asm = r#"
.global _start
.text
_start:
    movabs $0x8badf00d40570001, %rax
    ud2
"#;
    let elf = compile_static_gas_witness(asm);
    let program = carrick_mem::elf::ElfProgram::load(&elf, 62, &|_| None).expect("ELF program");
    let outcome = kvm_pool_fixture::try_run_program_with_root_affinity(&program, 32, 1, |_| {})
        .expect("loaded seat fault run");
    assert_eq!(outcome.run.terminating_signal, Some(libc::SIGILL));
    assert_eq!(outcome.run.exit_code, 128 + libc::SIGILL);
    let record = outcome
        .fault_record
        .expect("loaded seat fault doorbell must publish FaultDoorbellRecord");
    assert_eq!(record.vector, 6);
    assert_eq!(record.cs & 3, 3);
    // Every record word came from this loaded CPU's own re-entries: the
    // high-bit, asymmetric rax survives whole.
    assert_eq!(record.saved_rax, 0x8bad_f00d_4057_0001);
}

/// #2660: a woken member whose MM's Gate (the host's exclusion) refuses its
/// install in `schedule` is "not now": it parks on the Gate's release and
/// resumes exactly as the refused switch-in would have, never requeued to
/// poll the gate. Two live threads; the gate is raised once on each case:
/// 1. a pipe read woken with its adapter operation still pending, which must
///    return the written word;
/// 2. a futex wait woken with its result (0), which must return it.
///
/// The injected gate is lowered through the MM's release venue once the
/// refused record parks on it, or once a scheduler pass finds it requeued
/// (a poll, counted). Busy once, then success: the census must show both
/// raises, both parks, and no poll. Neither refusal may vacate the slot's
/// word while CR3 still stands on the refused MM's root (#3249): that
/// vacancy is the absence proof the host retires a child root's binding on.
#[test]
fn production_schedule_gate_refusal_parks_and_resumes_the_woken_wait() {
    let asm = r#"
.global _start
.text
_start:
    /* Control + worker stack: 0x4000 bytes RW anonymous. */
    xor %edi, %edi
    mov $0x4000, %esi
    mov $3, %edx
    mov $0x22, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    mov $9, %eax
    syscall
    test %rax, %rax
    js fail_mmap
    mov %rax, %r12
    movq $0, 0x0000(%r12)
    movq $0, 0x1000(%r12)
    movq $0, 0x2000(%r12)
    movq $0, 0x3000(%r12)
    /* Join timeout = { 5, 0 } at 0x20(%r12). */
    movq $5, 0x20(%r12)
    movq $0, 0x28(%r12)

    /* pipe2(0x40(%r12), 0): read end at 0x40, write end at 0x44. */
    lea 0x40(%r12), %rdi
    xor %esi, %esi
    mov $293, %eax
    syscall
    test %rax, %rax
    jnz fail_pipe

    /* Clone the worker thread (CLONE_VM..CLONE_CHILD_CLEARTID|SETTID). */
    mov $0x013d0f00, %edi
    lea 0x3ff0(%r12), %rsi
    mov %r12, %rdx
    mov %r12, %r10
    lea 0x100(%r12), %r8
    mov $56, %eax
    syscall
    test %rax, %rax
    js fail_clone
    jz worker

    /* 1. Arm the gate for this member's next switch-in with a pending
     *    adapter operation, then block in the pipe read. */
    mov $-446, %rax /* INJECT_GATE_AT_NEXT_OPERATION_SWITCH_IN */
    syscall
    test %rax, %rax
    jnz fail_arm_operation
    movl $1, 0x30(%r12)
    mov 0x40(%r12), %edi
    lea 0x50(%r12), %rsi
    mov $8, %edx
    xor %eax, %eax
    syscall
    cmp $8, %rax
    jne fail_read
    movabs $0x1122334455667788, %rdx
    cmp %rdx, 0x50(%r12)
    jne fail_read_value

    /* 2. Arm the gate for this member's next switch-in with a wake result,
     *    then block in FUTEX_WAIT on 0x38(%r12) == 0. */
    mov $-445, %rax /* INJECT_GATE_AT_NEXT_RESULT_SWITCH_IN */
    syscall
    test %rax, %rax
    jnz fail_arm_result
    movl $1, 0x34(%r12)
futex_wait_loop:
    lea 0x38(%r12), %rdi
    xor %esi, %esi /* FUTEX_WAIT */
    xor %edx, %edx
    xor %r10d, %r10d
    mov $202, %eax
    syscall
    cmpl $0, 0x38(%r12)
    je futex_wait_loop
    test %rax, %rax
    jnz fail_futex_result

    /* Join the worker. */
leader_join:
    mov (%r12), %edx
    test %edx, %edx
    jz census
    mov %r12, %rdi
    xor %esi, %esi /* FUTEX_WAIT */
    lea 0x20(%r12), %r10
    mov $202, %eax
    syscall
    cmp $-110, %rax
    je fail_join_timeout
    jmp leader_join

census:
    cmpq $77, 0x10(%r12)
    jne fail_worker
    mov $-444, %rax /* INJECT_GATE_CENSUS */
    syscall
    /* vacant-under-root = 0, raises = 2, polls = 0, parks = 2 */
    movabs $0x0000000200000002, %rdx
    cmp %rdx, %rax
    jne fail_census
    mov $7, %edi
    jmp die

worker:
    /* Every wait for the leader yields its CPU (the leader, CPU 0's root
     * thread, may run only there) and is bounded: a leader that never parks
     * or runs fails the run with its claim (INJECT_GATE_TARGET_STATE). */
    /* 1. Once the leader is parked in its read, write the word. */
    mov $0x100000, %r15
1:
    dec %r15
    jz worker_timeout
    cmpl $1, 0x30(%r12)
    je 2f
    mov $24, %eax /* sched_yield */
    syscall
    jmp 1b
2:
    dec %r15
    jz worker_timeout
    mov $-443, %rax /* INJECT_GATE_TARGET_PARKED */
    syscall
    test %rax, %rax
    jnz 3f
    mov $24, %eax /* sched_yield */
    syscall
    jmp 2b
3:
    movabs $0x1122334455667788, %rax
    mov %rax, 0x58(%r12)
    mov 0x44(%r12), %edi
    lea 0x58(%r12), %rsi
    mov $8, %edx
    mov $1, %eax
    syscall
    cmp $8, %rax
    jne worker_fail

    /* 2. Once the leader is parked in its futex wait, wake it. */
    mov $0x100000, %r15
4:
    dec %r15
    jz worker_timeout
    cmpl $1, 0x34(%r12)
    je 5f
    mov $24, %eax /* sched_yield */
    syscall
    jmp 4b
5:
    dec %r15
    jz worker_timeout
    mov $-443, %rax /* INJECT_GATE_TARGET_PARKED */
    syscall
    test %rax, %rax
    jnz 6f
    mov $24, %eax /* sched_yield */
    syscall
    jmp 5b
6:
    movl $1, 0x38(%r12)
    lea 0x38(%r12), %rdi
    mov $1, %esi /* FUTEX_WAKE */
    mov $1, %edx
    mov $202, %eax
    syscall
    cmp $1, %rax
    jne worker_fail
    movq $77, 0x10(%r12)
worker_fail:
    xor %edi, %edi
    mov $60, %eax /* raw SYS_exit on a non-last thread */
    syscall
    ud2
worker_timeout:
    mov $-442, %rax /* INJECT_GATE_TARGET_STATE */
    syscall
    mov %eax, %edi
    jmp die

fail_mmap:          mov $80, %edi; jmp die
fail_pipe:          mov $81, %edi; jmp die
fail_clone:         mov $82, %edi; jmp die
fail_arm_operation: mov $83, %edi; jmp die
fail_read:          mov $84, %edi; jmp die
fail_read_value:    mov $85, %edi; jmp die
fail_arm_result:    mov $86, %edi; jmp die
fail_futex_result:  mov $87, %edi; jmp die
fail_join_timeout:  mov $88, %edi; jmp die
fail_worker:        mov $89, %edi; jmp die
fail_census:
    /* 120 + n: n refused switch-ins vacated the slot's word while CR3
     * still stood on the refused MM's root (#3249). */
    mov %rax, %rdx
    shr $48, %rdx
    jz 1f
    lea 120(%rdx), %edi
    jmp die
1:
    /* 100 + polls: a requeued (polling) refusal is 101 or 102. */
    shr $16, %rax
    and $0xffff, %eax
    lea 100(%rax), %edi
    jmp die

die:
    mov $231, %eax
    syscall
    ud2
"#;

    let elf = compile_static_gas_witness(asm);
    let outcome = run_instrumented_pool_fixture(&elf, 64);
    assert_eq!(
        outcome.run.exit_code,
        7,
        "a gate-refused switch-in must park on the gate's release and resume \
         its woken wait (exit 101/102: it polled the gate instead; 121/122: \
         it vacated the slot's word with CR3 still on the MM's root, #3249; \
         128 and up: the worker's bounded wait for it ran out): {}",
        String::from_utf8_lossy(&outcome.run.stderr)
    );
    assert_eq!(outcome.run.terminating_signal, None);
    assert_eq!(outcome.physical.refusal_overflow_count().unwrap(), 0);
}

/// #2660: the busy-loser race with both CPUs faulting in the window at once.
/// The sibling's in-guest first touch may publish a page of the loser's
/// applied span before the loser's settlement crossing reads it, and the
/// carrier's exclusions raise the MM's Gate while the other CPU schedules a
/// record: neither may be a carrier or guest fatal.
#[test]
fn two_live_threads_fault_one_window_while_its_busy_loser_settles() {
    let elf = kvm_pool_fixture::assemble_fixture("native_selected_busy_race.S", &[]);
    let outcome = run_instrumented_pool_fixture(&elf, 64);
    assert_eq!(
        outcome.run.exit_code, 7,
        "both CPUs must complete their faults in the contended window: {:?}",
        outcome.run
    );
    assert_eq!(outcome.run.terminating_signal, None);
    assert_eq!(outcome.physical.refusal_overflow_count().unwrap(), 0);
}

/// Codex r31 P0 #2 (#2975): a shared file `mmap` hitting a `PreparedOverlap`
/// must park, release its execution slot, and resume after the overlap clears
/// (both when window slots are free and when the window slot budget is already
/// exhausted).
#[test]
fn production_file_mmap_prepared_conflict_once_parks_and_resumes() {
    let c_src = r#"
static long sc(long n, long a, long b, long c, long d, long e, long f) {
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    long ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}
#define AT_FDCWD (-100L)
#define O_RDWR 2L
#define O_CREAT 0100L
#define O_TRUNC 01000L
#define O_CLOEXEC 02000000L
#define PROT_RW 3L
#define MAP_SHARED 1L
#define MAP_PRIVATE 2L
#define MAP_ANONYMOUS 0x20L
#define MAP_FIXED_NOREPLACE 0x100000L
#define EINVAL (-22L)
#define ENOSYS (-38L)
#define EEXIST (-17L)
#define INJECT_PREPARED_CONFLICT_ONCE (-494LL)
#define INJECT_WAIT_PARK_CENSUS (-493LL)
#define INJECT_OPERATION_TOKEN_ACTIVE (-428LL)
#define CHUNK (2ULL << 20)
#define BATCH_BYTES (32ULL * CHUNK)

static int is_err(long p) {
    return p < 0 && p >= -4095L;
}

void _start(void) {
    long wfd = sc(257, AT_FDCWD, (long)"/w", O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0644, 0, 0);
    if (wfd < 0 || sc(77, wfd, 4096, 0, 0, 0, 0) != 0) sc(231, 90, 0, 0, 0, 0, 0);
    sc(INJECT_PREPARED_CONFLICT_ONCE, 0, 0, 0, 0, 0, 0);
    long p = sc(9, 0, 4096, PROT_RW, MAP_SHARED, wfd, 0);
    if (p == 0 || is_err(p)) sc(231, 91, 0, 0, 0, 0, 0);
    long parks = sc(INJECT_WAIT_PARK_CENSUS, 0, 0, 0, 0, 0, 0);
    if (parks != 1) sc(231, 92, 0, 0, 0, 0, 0);
    *(volatile unsigned char *)p = 0x42;
    unsigned char byte = 0;
    if (sc(17, wfd, (long)&byte, 1, 0, 0, 0) != 1 || byte != 0x42) sc(231, 93, 0, 0, 0, 0, 0);

    long sat_fd = sc(257, AT_FDCWD, (long)"/sat", O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0644, 0, 0);
    if (sat_fd < 0 || sc(77, sat_fd, (long)(72ULL << 30), 0, 0, 0, 0) != 0) sc(231, 94, 0, 0, 0, 0, 0);
    // Every saturating mapping stays live: an unmapped chunk's window slot
    // is reclaimed once its last source goes (#3176).
    unsigned long off = 0;
    for (int i = 0; i < 64; i++) {
        long m = sc(9, 0, (long)BATCH_BYTES, PROT_RW, MAP_SHARED, sat_fd, (long)off);
        if (m == ENOSYS) break;
        if (is_err(m)) sc(231, 95, 0, 0, 0, 0, 0);
        off += BATCH_BYTES;
    }
    for (int i = 0; i < 128; i++) {
        long m = sc(9, 0, (long)CHUNK, PROT_RW, MAP_SHARED, sat_fd, (long)off);
        if (m == ENOSYS) break;
        if (is_err(m)) sc(231, 96, 0, 0, 0, 0, 0);
        off += CHUNK;
    }

    sc(INJECT_PREPARED_CONFLICT_ONCE, 0, 0, 0, 0, 0, 0);
    long sat_p = sc(9, 0, 4096, PROT_RW, MAP_SHARED, sat_fd, (long)off);
    if (sat_p != ENOSYS) sc(231, 97, 0, 0, 0, 0, 0);
    long parks2 = sc(INJECT_WAIT_PARK_CENSUS, 0, 0, 0, 0, 0, 0);
    if (parks2 != 2) sc(231, 98, 0, 0, 0, 0, 0);
    if (sc(INJECT_OPERATION_TOKEN_ACTIVE, 0, 0, 0, 0, 0, 0) != 0) sc(231, 104, 0, 0, 0, 0, 0);

    long occ = sc(9, 0, 4096, PROT_RW, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (is_err(occ)) sc(231, 99, 0, 0, 0, 0, 0);
    sc(INJECT_PREPARED_CONFLICT_ONCE, 0, 0, 0, 0, 0, 0);
    long col_p = sc(9, occ, 4096, PROT_RW, MAP_SHARED | MAP_FIXED_NOREPLACE, sat_fd, (long)off);
    if (col_p != EEXIST) sc(231, 100, 0, 0, 0, 0, 0);
    long parks3 = sc(INJECT_WAIT_PARK_CENSUS, 0, 0, 0, 0, 0, 0);
    if (parks3 != 2) sc(231, 101, 0, 0, 0, 0, 0);
    if (sc(INJECT_OPERATION_TOKEN_ACTIVE, 0, 0, 0, 0, 0, 0) != 0) sc(231, 105, 0, 0, 0, 0, 0);
    long sat_p2 = sc(9, 0, 4096, PROT_RW, MAP_SHARED, sat_fd, (long)off);
    if (sat_p2 != ENOSYS) sc(231, 102, 0, 0, 0, 0, 0);
    long parks4 = sc(INJECT_WAIT_PARK_CENSUS, 0, 0, 0, 0, 0, 0);
    if (parks4 != 3) sc(231, 103, 0, 0, 0, 0, 0);
    if (sc(INJECT_OPERATION_TOKEN_ACTIVE, 0, 0, 0, 0, 0, 0) != 0) sc(231, 106, 0, 0, 0, 0, 0);

    sc(INJECT_PREPARED_CONFLICT_ONCE, 0, 0, 0, 0, 0, 0);
    long bad_p = sc(9, 0, 4096, PROT_RW, MAP_SHARED, wfd, (long)(1ULL << 63));
    if (bad_p != EINVAL) sc(231, 107, 0, 0, 0, 0, 0);
    long parks5 = sc(INJECT_WAIT_PARK_CENSUS, 0, 0, 0, 0, 0, 0);
    if (parks5 != 4) sc(231, 108, 0, 0, 0, 0, 0);
    if (sc(INJECT_OPERATION_TOKEN_ACTIVE, 0, 0, 0, 0, 0, 0) != 0) sc(231, 109, 0, 0, 0, 0, 0);

    sc(231, 7, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}
"#;
    let elf = compile_static_c_witness(c_src);

    let shared_dir = tempfile::tempdir().expect("shared host dir");
    let mut dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
    dispatcher.set_fs_backend(Box::new(
        carrick_vfs::fs_backend::HostFsBackend::from_path(shared_dir.path())
            .expect("host filesystem"),
    ));
    let outcome =
        kvm_pool_fixture::run_instrumented_pool_fixture_with_dispatcher(&elf, 4096, dispatcher);
    assert_eq!(
        outcome.run.exit_code,
        7,
        "{}",
        String::from_utf8_lossy(&outcome.run.stderr)
    );
    assert_eq!(outcome.run.terminating_signal, None);
    assert_eq!(outcome.physical.refusal_overflow_count().unwrap(), 0);
}

/// #3259: a private file `mmap` whose metadata provisioning meets the bank
/// append window held by a peer vCPU parks on its space's `Metadata`, and
/// runs again once that peer closes the window, which it does only after the
/// call is parked. Before, the serving call forwarded (`MetadataBankBusy`)
/// and the staged-file adapter answered the guest `ENOSYS` (exit 38).
#[test]
fn production_file_mmap_parks_on_a_peer_held_bank_window_until_its_close() {
    let c_src = r#"
static long sc(long n, long a, long b, long c, long d, long e, long f) {
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    long ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}
#define AT_FDCWD (-100L)
#define O_RDWR 2L
#define O_CREAT 0100L
#define O_TRUNC 01000L
#define O_CLOEXEC 02000000L
#define PROT_RW 3L
#define MAP_PRIVATE 2L
#define ENOSYS (-38L)
#define INJECT_WAIT_PARK_CENSUS (-493LL)
#define INJECT_METADATA_REQUIRED_ONCE (-492LL)
#define INJECT_WAIT_HANDBACK_CENSUS (-491LL)
#define INJECT_HOLD_BANK_WINDOW_ON_PEER (-403LL)
#define INJECT_BANK_WINDOW_STATE (-402LL)
#define INJECT_CANCEL_BANK_WINDOW_HOLD (-401LL)
#define BANK_HELD 2
#define BANK_CLOSED_AFTER_PARK 3

static int is_err(long p) {
    return p < 0 && p >= -4095L;
}

static void fail(long code) {
    sc(INJECT_CANCEL_BANK_WINDOW_HOLD, 0, 0, 0, 0, 0, 0);
    sc(231, code, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}

void _start(void) {
    long fd = sc(257, AT_FDCWD, (long)"/bank", O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0644, 0, 0);
    if (fd < 0 || sc(1, fd, (long)"c4ok", 4, 0, 0, 0) != 4 || sc(77, fd, 4096, 0, 0, 0, 0) != 0)
        fail(90);
    if (sc(INJECT_HOLD_BANK_WINDOW_ON_PEER, 0, 0, 0, 0, 0, 0) != 0) fail(91);
    /* The peer opens the window from its idle pass; the bound only turns a
       peer that never holds into a failure. */
    for (unsigned long i = 0; sc(INJECT_BANK_WINDOW_STATE, 0, 0, 0, 0, 0, 0) != BANK_HELD; i++)
        if (i > (1UL << 26)) fail(92);
    if (sc(INJECT_METADATA_REQUIRED_ONCE, 0, 0, 0, 0, 0, 0) != 0) fail(93);
    long p = sc(9, 0, 4096, PROT_RW, MAP_PRIVATE, fd, 0);
    if (p == ENOSYS) fail(38);
    if (p == 0 || is_err(p)) fail(94);
    volatile const char *bytes = (volatile const char *)p;
    if (bytes[0] != 'c' || bytes[1] != '4' || bytes[2] != 'o' || bytes[3] != 'k') fail(95);
    if (sc(INJECT_BANK_WINDOW_STATE, 0, 0, 0, 0, 0, 0) != BANK_CLOSED_AFTER_PARK) fail(96);
    if (sc(INJECT_WAIT_PARK_CENSUS, 0, 0, 0, 0, 0, 0) != 1) fail(97);
    if (sc(INJECT_WAIT_HANDBACK_CENSUS, 0, 0, 0, 0, 0, 0) != 0) fail(98);
    sc(231, 7, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}
"#;
    let elf = compile_static_c_witness(c_src);
    let shared_dir = tempfile::tempdir().expect("shared host dir");
    let mut dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
    dispatcher.set_fs_backend(Box::new(
        carrick_vfs::fs_backend::HostFsBackend::from_path(shared_dir.path())
            .expect("host filesystem"),
    ));
    let outcome =
        kvm_pool_fixture::run_instrumented_pool_fixture_with_dispatcher(&elf, 4096, dispatcher);
    assert_eq!(
        outcome.run.exit_code,
        7,
        "38 = staged-file adapter ENOSYS, 96 = bank-window state not BANK_CLOSED_AFTER_PARK after wake (#3426): {}",
        String::from_utf8_lossy(&outcome.run.stderr)
    );
    assert_eq!(outcome.run.terminating_signal, None);
    assert_eq!(
        outcome
            .physical
            .refusal_count(carrick_abi::NativeNr(9))
            .unwrap(),
        0,
        "the mmap is never a counted refusal"
    );
    assert_eq!(outcome.physical.refusal_overflow_count().unwrap(), 0);
}

/// #3176: a `MAP_SHARED|MAP_ANONYMOUS` mapping is a window onto a host
/// object, so when its metadata provisioning meets the bank append window
/// held by a peer vCPU it parks on its space's `Metadata` exactly as a file
/// mapping does ("Busy once, then success"), and runs again once that peer
/// closes the window, which it does only after the call is parked. Before,
/// the parked reprobe read the raw `MAP_ANONYMOUS` bit, answered "rerun"
/// and never parked: the peer never saw a parked waiter (exit 96/97). The
/// mapping it then returns is shared by two live processes: a forked child
/// stores into it and the parent reads the store.
#[test]
fn production_shared_anonymous_mmap_parks_on_a_peer_held_bank_window_until_its_close() {
    let c_src = r#"
static long sc(long n, long a, long b, long c, long d, long e, long f) {
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    long ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}
#define PROT_RW 3L
#define MAP_SHARED 1L
#define MAP_ANONYMOUS 0x20L
#define ENOSYS (-38L)
#define INJECT_WAIT_PARK_CENSUS (-493LL)
#define INJECT_METADATA_REQUIRED_ONCE (-492LL)
#define INJECT_HOLD_BANK_WINDOW_ON_PEER (-403LL)
#define INJECT_BANK_WINDOW_STATE (-402LL)
#define INJECT_CANCEL_BANK_WINDOW_HOLD (-401LL)
#define BANK_HELD 2
#define BANK_CLOSED_AFTER_PARK 3

static int is_err(long p) {
    return p < 0 && p >= -4095L;
}

static void fail(long code) {
    sc(INJECT_CANCEL_BANK_WINDOW_HOLD, 0, 0, 0, 0, 0, 0);
    sc(231, code, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}

void _start(void) {
    long fd = sc(257, -100L, (long)"/bank", 2L | 0100L | 01000L | 02000000L, 0644, 0, 0);
    if (fd < 0 || sc(1, fd, (long)"c4ok", 4, 0, 0, 0) != 4) fail(90);
    long r = sc(INJECT_HOLD_BANK_WINDOW_ON_PEER, 0, 0, 0, 0, 0, 0);
    if (r != 0) fail(91);
    /* The peer opens the window from its idle pass; the bound only turns a
       peer that never holds into a failure. */
    for (unsigned long i = 0; sc(INJECT_BANK_WINDOW_STATE, 0, 0, 0, 0, 0, 0) != BANK_HELD; i++)
        if (i > (1UL << 26)) fail(92);
    if (sc(INJECT_METADATA_REQUIRED_ONCE, 0, 0, 0, 0, 0, 0) != 0) fail(93);
    long p = sc(9, 0, 4096, PROT_RW, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (p == ENOSYS) fail(38);
    if (p == 0 || is_err(p)) fail(94);
    volatile char *bytes = (volatile char *)p;
    if (bytes[0] != 0) fail(95);
    if (sc(INJECT_BANK_WINDOW_STATE, 0, 0, 0, 0, 0, 0) != BANK_CLOSED_AFTER_PARK) fail(96);
    if (sc(INJECT_WAIT_PARK_CENSUS, 0, 0, 0, 0, 0, 0) != 1) fail(97);
    bytes[0] = 'p';
    long child = sc(57, 0, 0, 0, 0, 0, 0);
    if (child == 0) {
        if (bytes[0] != 'p') sc(231, 3, 0, 0, 0, 0, 0);
        bytes[0] = 'c';
        sc(231, 0, 0, 0, 0, 0, 0);
        __builtin_unreachable();
    }
    if (child < 0) fail(80);
    int status = -1;
    if (sc(61, child, (long)&status, 0, 0, 0, 0) != child) fail(81);
    if (status != 0) fail(82);
    if (bytes[0] != 'c') fail(83);
    sc(231, 7, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}
"#;
    let elf = compile_static_c_witness(c_src);
    let shared_dir = tempfile::tempdir().expect("shared host dir");
    let mut dispatcher = carrick_kernel::dispatch::SyscallDispatcher::default();
    dispatcher.set_fs_backend(Box::new(
        carrick_vfs::fs_backend::HostFsBackend::from_path(shared_dir.path())
            .expect("host filesystem"),
    ));
    let outcome =
        kvm_pool_fixture::run_instrumented_pool_fixture_with_dispatcher(&elf, 4096, dispatcher);
    assert_eq!(
        outcome.run.exit_code,
        7,
        "38 = ENOSYS, 96/97 = the shared anonymous mmap never parked on the held bank window (#3176), 8x = the forked child's store was not shared: {}",
        String::from_utf8_lossy(&outcome.run.stderr)
    );
    assert_eq!(outcome.run.terminating_signal, None);
    assert_eq!(
        outcome
            .physical
            .refusal_count(carrick_abi::NativeNr(9))
            .unwrap(),
        0,
        "the mmap is never a counted refusal"
    );
    assert_eq!(outcome.physical.refusal_overflow_count().unwrap(), 0);
}

/// Compile a freestanding static C witness for the CPL0 pool fixture.
fn compile_static_c_witness(c_src: &str) -> Vec<u8> {
    let dir = tempfile::tempdir().expect("tempdir for c witness");
    let src = dir.path().join("witness.c");
    let out = dir.path().join("witness");
    std::fs::write(&src, c_src).expect("write witness.c");
    let compiled = std::process::Command::new("timeout")
        .args([
            "10",
            "cc",
            "-nostdlib",
            "-static",
            "-no-pie",
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-O1",
            "-Wl,--build-id=none",
        ])
        .arg(&src)
        .arg("-o")
        .arg(&out)
        .output()
        .expect("compile c witness");
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    std::fs::read(&out).expect("read compiled witness ELF")
}

/// #2725 x86 regression coverage: `munmap` of an ELF `.text` page succeeds
/// (returning 0) on x86 CPL0 and retires the mapping so a subsequent call into
/// that page faults with `SIGSEGV`. (Note: x86 CPL0 already passed this on main
/// via its delegated owner proposal path; the red-first ELF-text witness is on
/// the soft AArch64 lane.)
#[test]
fn production_munmap_elf_text_unmaps_and_faults_on_fetch() {
    let asm = r#"
.global _start
.text
_start:
    /* Prove the second .text page is mapped and executable. */
    call helper_page

    /* munmap(helper_page, 4096) — x86_64 syscall 11. */
    lea helper_page(%rip), %rdi
    mov $0x1000, %esi
    mov $11, %eax
    syscall
    test %rax, %rax
    jnz fail_munmap

    /* Jumping into the unmapped .text page must fault SIGSEGV. */
    call helper_page

    mov $91, %edi
    jmp die

fail_munmap:
    /* Return -errno (e.g. 22 for -EINVAL) as exit code so failures are explicit. */
    neg %rax
    mov %eax, %edi
die:
    mov $231, %eax
    syscall
    ud2

.balign 4096
helper_page:
    ret
.balign 4096
"#;

    let elf = compile_static_gas_witness(asm);
    let outcome = run_pool_fixture(&elf, 16);
    assert_eq!(
        outcome.run.terminating_signal,
        Some(libc::SIGSEGV),
        "expected SIGSEGV after munmap of ELF .text (exit_code={})",
        outcome.run.exit_code
    );
    assert_eq!(outcome.run.exit_code, 128 + libc::SIGSEGV);
}

/// #2725 x86 regression coverage: `munmap` of an unmapped hole (`0x5000_0000`)
/// and x86's low carrier window (`X86_KERNEL_WINDOW_BASE` `0x1000_0000`) must
/// return 0 (Linux semantics) and leave the carrier and subsequent syscalls
/// alive.
#[test]
fn production_munmap_hole_and_carrier_window_return_zero_and_keep_carrier_alive() {
    let asm = r#"
.global _start
.text
_start:
    /* munmap(0x5000_0000, 4096) — unmapped hole, must return 0. */
    mov $0x50000000, %rdi
    mov $0x1000, %esi
    mov $11, %eax
    syscall
    test %rax, %rax
    jnz fail_hole

    /* munmap(0x1000_0000, 4096) — X86_KERNEL_WINDOW_BASE, must return 0 and stay alive. */
    mov $0x10000000, %rdi
    mov $0x1000, %esi
    mov $11, %eax
    syscall
    test %rax, %rax
    jnz fail_x86_window

    /* Subsequent syscall (getpid = 39) must still succeed. */
    mov $39, %eax
    syscall
    cmp $0, %rax
    jle fail_getpid

    mov $7, %edi
    jmp die

fail_hole:
    neg %rax
    add $100, %rax
    mov %eax, %edi
    jmp die
fail_x86_window:
    neg %rax
    add $150, %rax
    mov %eax, %edi
    jmp die
fail_getpid:
    mov $24, %edi
die:
    mov $231, %eax
    syscall
    ud2
"#;

    let elf = compile_static_gas_witness(asm);
    let outcome = run_pool_fixture(&elf, 32);
    assert_eq!(
        outcome.run.terminating_signal, None,
        "unexpected terminating signal after munmap of hole/carrier window (exit_code={})",
        outcome.run.exit_code
    );
    assert_eq!(
        outcome.run.exit_code, 7,
        "expected clean exit 7 after munmap of hole and carrier windows"
    );
}
