#![allow(clippy::expect_used, clippy::panic)]

use crate::{SoftBootImage, SoftCarrier};
use carrick_hal::VcpuExit;
use carrick_kernel::dispatch::SyscallDispatcher;
use carrick_softcpu_x86::TscClock;
use carrick_x86::fault::{FAULT_DOORBELL_PORT, FaultDoorbellRecord, X86_FAULT_RECORD_U32_WORDS};
use carrick_x86_cpl0_host::cpl0_boot::{Cpl0BootCarrier, USER_CODE};

#[test]
fn production_boot_vcpus_read_the_vm_block_clock() {
    // RDTSC; shl rdx, 32; or rax, rdx; UD2. The bootstrap fault stub
    // reports the full RAX at the deliberate stop, with SMEP still enabled.
    const READ_TSC: &[u8] = &[
        0x0f, 0x31, 0x48, 0xc1, 0xe2, 0x20, 0x48, 0x09, 0xd0, 0x0f, 0x0b,
    ];
    let dispatcher = SyscallDispatcher::default();
    let root = dispatcher.capture_one_task_context().expect("issued root");
    let mut carrier = SoftCarrier::boot(
        root.kernel().physical_frame_inventory(),
        SoftBootImage {
            elf: include_bytes!(env!("CARRICK_X86_CPL0_IMAGE")),
            programs: [READ_TSC; 2],
            initial_extent_bytes: Some(0x20_000),
            fixture_image: false,
            ipc: carrick_kernel::kernel::continuation::ipc::host_window_backing(&dispatcher),
        },
        1_000,
    )
    .expect("production carrier boot");
    assert!(carrier.cpu_count() >= 2, "need a boot CPU and a sibling");
    let clock = carrier.custody().memory().vm().tsc_clock();

    // Advance the clock the VM actually booted with. At one tick per block,
    // these distinct samples are far ahead of the host clock and exercise
    // both halves of RDTSC. Zero Hz samples just the floor on the host side.
    for (cpu, blocks) in [0x0012_3456_89ab_cdef, 0x0021_7654_fedc_ba98]
        .into_iter()
        .enumerate()
    {
        let previous = clock.now_tsc(0);
        clock.account_blocks(blocks);
        assert_eq!(
            clock.now_tsc(0) - previous,
            blocks,
            "production floor advance"
        );
        let before = clock.now_tsc(0);
        let mut words = [0; X86_FAULT_RECORD_U32_WORDS];
        for word in &mut words {
            match carrier.run_cpu(cpu).expect("run guest RDTSC fixture") {
                VcpuExit::IoOut {
                    port: FAULT_DOORBELL_PORT,
                    data,
                } => *word = u32::from_le_bytes(data.try_into().expect("32-bit fault output")),
                _ => panic!("cpu {cpu}: expected the bootstrap fault doorbell"),
            }
        }
        let record = FaultDoorbellRecord::from_u32_words(&words).expect("boot fault record");
        assert_eq!(record.vector, 6, "cpu {cpu}: expected UD2, got {record:x?}");
        assert_eq!(record.cs & 3, 3, "cpu {cpu}: fault must come from CPL3");
        let guest_ud2 =
            USER_CODE + cpu as u64 * carrick_softmmu::PAGE_SIZE_4K + (READ_TSC.len() - 2) as u64;
        assert_eq!(record.rip, guest_ud2, "cpu {cpu}: wrong fault site");
        let observed = record.saved_rax;
        let after = clock.now_tsc(0);
        assert!(
            (before..=after).contains(&observed),
            "cpu {cpu} RDTSC {observed:#x} missed the VM block clock {before:#x}..={after:#x}"
        );
    }
}

#[test]
fn production_boot_uses_unbounded_budget_while_bounded_boot_stops_at_limit() {
    use crate::carrier::{SoftStop, SoftX86Carrier};
    let dispatcher = SyscallDispatcher::default();
    let root = dispatcher.capture_one_task_context().expect("issued root");
    let topology = carrick_hal::carrier::carrier_topology(&SoftX86Carrier);

    // 1. Production boot uses SoftBlockBudget::Unbounded and reaches its first
    //    real CPL0 carrier exit (many blocks past boot entry) without StepBudget.
    let mut prod = SoftCarrier::boot_production_with_topology(
        root.kernel().physical_frame_inventory(),
        0x20_000,
        carrick_kernel::kernel::continuation::ipc::host_window_backing(&dispatcher),
        &topology,
    )
    .expect("production carrier boot");
    let _exit = prod
        .run_cpu(0)
        .expect("production SoftCarrier must run unbounded past boot");
    assert!(
        !matches!(prod.trace().stop, Some(SoftStop::StepBudget { .. })),
        "production SoftCarrier unexpectedly hit StepBudget: {:?}",
        prod.trace().stop
    );
    assert!(
        prod.trace().blocks > 1,
        "expected production boot to retire multiple blocks, got {}",
        prod.trace().blocks
    );

    // 2. Negative witness: explicit SoftCarrier::boot(..., 1) enforces SoftBlockBudget::Bounded(1)
    //    before reaching the first CPL0 IoOut (which prod proved takes > 1 block).
    //    Use finite `UD2` so an unbounded mutant terminates cleanly at the fault doorbell
    //    instead of spinning forever, failing the `panic!` assertion immediately.
    const FINITE_UD2: &[u8] = &[0x0f, 0x0b];
    let mut bounded = SoftCarrier::boot(
        root.kernel().physical_frame_inventory(),
        SoftBootImage {
            elf: include_bytes!(env!("CARRICK_X86_CPL0_IMAGE")),
            programs: [FINITE_UD2; 2],
            initial_extent_bytes: Some(0x20_000),
            fixture_image: false,
            ipc: carrick_kernel::kernel::continuation::ipc::host_window_backing(&dispatcher),
        },
        1,
    )
    .expect("bounded carrier boot");
    let err = match bounded.run_cpu(0) {
        Ok(_) => panic!("bounded SoftCarrier::boot must stop at StepBudget"),
        Err(err) => err,
    };
    assert!(
        matches!(bounded.trace().stop, Some(SoftStop::StepBudget { .. })),
        "expected SoftStop::StepBudget, got {:?} (err={err})",
        bounded.trace().stop
    );
    assert_eq!(bounded.trace().blocks, 1);
}
