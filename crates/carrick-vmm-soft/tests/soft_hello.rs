//! M1 (#671): the production CPL0 ring image runs a static hello on the
//! VM-free `SoftMachine` to its exit. The stopped carrier is booted, bound
//! and admitted through the shared neutral boot, then handed to the shared
//! production worker custody (`ProductionWorkerParts`,
//! `ProductionCpuFactory`, `CarrierCpu` over the soft `carrick_hal::CarrierCpu`);
//! the root lease's doorbells and forwards are served by the same shared
//! lease services the KVM stopped-worker witnesses drive. Hosted-CI shaped:
//! no /dev/kvm and no host privileges.

#![cfg(all(target_arch = "x86_64", target_os = "linux"))]
#![allow(clippy::expect_used, clippy::panic)]

use carrick_guest_mem::GuestMemory as _;
use carrick_hal::x8664_arch::{SyscallNorm, X8664GuestArch};
use carrick_kernel::dispatch::{DispatchOutcome, StdioReadiness, SyscallDispatcher};
use carrick_kernel::kernel::KernelContext;
use carrick_vmm_soft::{SoftBootImage, SoftCarrier, publish_worker_backings};
use carrick_x86_cpl0_host::carrier_cpu::CarrierRunExit;
use carrick_x86_cpl0_host::cpl0_boot::{
    Cpl0BootCarrier as _, InitialReservationLimits, PhysicalProcessExit, initial_extent_bytes_for,
    load_guest_mm,
};

use carrick_x86_cpl0_host::host_readiness::{
    BoundHostFds, HostReadinessStep, ReadinessCrossing, ReadinessWait, StdioBinding,
    sample_host_readiness,
};
use std::time::{Duration, Instant};

mod common;
#[path = "../../carrick-cli/tests/fixtures/x86_process_entry.rs"]
mod x86_process_entry;
use common::{bind_issued_root, inventory, static_elf};

const PRODUCTION: &[u8] = include_bytes!(env!("CARRICK_X86_CPL0_IMAGE"));
/// Soft blocks one run may retire before it is a hang.
const MAX_BLOCKS: u64 = 4_000_000;
/// Carrier exits the root lease may take before the run is a hang.
const MAX_EXITS: usize = 256;

std::thread_local! {
    /// `WORK_PORT` doorbells this thread's run loop has served. A run's
    /// lease, its soft vCPU and its step observer all run on the test's
    /// thread, so a witness reads its own run's crossings here.
    static WORK_DOORBELLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// `FORK_STOCK_PORT` doorbells this thread's run loop has served whose
    /// service published a `PendingEdit` release: on the root's MM, and on
    /// any other MM (a committed child's).
    static FORK_STOCK_PENDING_EDITS: std::cell::Cell<(u64, u64)> =
        const { std::cell::Cell::new((0, 0)) };
}

/// `write(1, "hello\n", 6); exit_group(0); ud2`, as the KVM M0/M1 hello.
const HELLO: &[u8] = &[
    0xbf, 1, 0, 0, 0, // mov edi, 1
    0x48, 0x8d, 0x35, 0x17, 0, 0, 0, // lea rsi, [rip + message]
    0xba, 6, 0, 0, 0, // mov edx, 6
    0xb8, 1, 0, 0, 0, // mov eax, 1 (write)
    0x0f, 0x05, // syscall
    0x31, 0xff, // xor edi, edi
    0xb8, 0xe7, 0, 0, 0, // mov eax, 231 (exit_group)
    0x0f, 0x05, // syscall
    0x0f, 0x0b, // ud2
    b'h', b'e', b'l', b'l', b'o', b'\n',
];

/// mmap one anonymous page, write through its first fault, and print the
/// bytes from that page. Exit 1 if mmap fails.
const ANONYMOUS_HELLO: &[u8] = &[
    0x31, 0xff, // xor edi, edi
    0xbe, 0, 0x10, 0, 0, // mov esi, 4096
    0xba, 3, 0, 0, 0, // mov edx, PROT_READ | PROT_WRITE
    0x41, 0xba, 0x22, 0, 0, 0, // mov r10d, MAP_PRIVATE | MAP_ANONYMOUS
    0x41, 0xb8, 0xff, 0xff, 0xff, 0xff, // mov r8d, -1
    0x45, 0x31, 0xc9, // xor r9d, r9d
    0xb8, 9, 0, 0, 0, // mov eax, 9 (mmap)
    0x0f, 0x05, // syscall
    0x48, 0x85, 0xc0, // test rax, rax
    0xbf, 1, 0, 0, 0, // mov edi, 1
    0x78, 0x1d, // js exit_group
    0x48, 0x89, 0xc6, // mov rsi, rax
    0xc7, 0x06, b'h', b'e', b'l', b'l', // mov dword ptr [rsi], "hell"
    0x66, 0xc7, 0x46, 4, b'o', b'\n', // mov word ptr [rsi+4], "o\n"
    0xba, 6, 0, 0, 0, // mov edx, 6
    0xb8, 1, 0, 0, 0, // mov eax, 1 (write)
    0x0f, 0x05, // syscall
    0x31, 0xff, // xor edi, edi
    0xb8, 0xe7, 0, 0, 0, // mov eax, 231 (exit_group)
    0x0f, 0x05, // syscall
    0x0f, 0x0b, // ud2
];

/// What the soft root lease did, and how far it got.
#[derive(Debug)]
struct HelloRun {
    stdout: Vec<u8>,
    stdout_at: Vec<Instant>,
    exit: Option<i32>,
    exits: Vec<String>,
    failure: Option<String>,
}

impl HelloRun {
    fn summary(&self) -> String {
        let path = self.exits.join(" -> ");
        match (&self.failure, self.exit) {
            (Some(failure), _) => format!(
                "boots to [{path}] / fails at {failure} (stdout {:?})",
                String::from_utf8_lossy(&self.stdout)
            ),
            (None, Some(code)) => format!(
                "boots to exit {code} with stdout {:?} via [{path}]",
                String::from_utf8_lossy(&self.stdout)
            ),
            (None, None) => format!("boots to [{path}] / fails at exit budget"),
        }
    }
}

/// Two one-byte stdout writes, then `exit_group(0)`: two forward stops whose
/// order and bytes a receipt witness can tell apart.
const TWO_WRITES: &[u8] = &[
    0xbf, 1, 0, 0, 0, // mov edi, 1
    0x48, 0x8d, 0x35, 0x21, 0, 0, 0, // lea rsi, [rip + message]
    0xba, 1, 0, 0, 0, // mov edx, 1
    0xb8, 1, 0, 0, 0, // mov eax, 1 (write)
    0x0f, 0x05, // syscall
    0x48, 0xff, 0xc6, // inc rsi
    0xb8, 1, 0, 0, 0, // mov eax, 1 (write)
    0x0f, 0x05, // syscall
    0x31, 0xff, // xor edi, edi
    0xb8, 0xe7, 0, 0, 0, // mov eax, 231 (exit_group)
    0x0f, 0x05, // syscall
    0x0f, 0x0b, // ud2
    b'a', b'b',
];

/// What [`drive`] does to the first forward's crossing receipt (#3948 L4b).
#[derive(Clone, Copy)]
enum ReceiptProbe {
    /// Capture the same stop again before completing its receipt.
    RepeatCapture,
    /// Serve the forward, keep its receipt across the next guest entry, and
    /// complete it at the following stop.
    HeldAcrossEntry,
    /// Give the task up at the first forward's stop and load it again
    /// before capturing: the reloaded seat must issue nothing.
    ReloadBeforeCapture,
    /// Give the task up after the first forward's receipt is issued, load
    /// it again, and complete the retained receipt before any entry.
    RetainedAcrossReload,
    /// Like `HeldAcrossEntry`, but first ask the seat to serve the held
    /// receipt as a retained forward at the following stop.
    RetainedServiceHeldAcrossEntry,
    /// Fail the first forward's service, then capture the same stop again.
    FailedCapture,
    /// Hold the first forward's receipt across an entry, capture the second
    /// forward's, give the task up and load it again, then complete both.
    ReloadDischargesOne,
}

/// What the probed seat answered.
#[derive(Default)]
struct ReceiptProbeResult {
    /// The second capture's refusal, and whether its service callback ran.
    repeat: Option<(Option<String>, bool)>,
    /// The held receipt's completion refusal at the next stop.
    stale: Option<Option<String>>,
    /// The reloaded seat's capture refusal, and whether its service ran.
    reloaded: Option<(Option<String>, bool)>,
    /// The held receipt's retained-service refusal, and whether it served.
    retained_stale: Option<(Option<String>, bool)>,
    /// The failed capture's error, the recapture's refusal, and how many
    /// services ran on the stop.
    failed: Option<(Option<String>, Option<String>, u32)>,
    /// The second completion's refusal on one load.
    spent_load: Option<Option<String>>,
}

thread_local! {
    static RECEIPT_PROBE: std::cell::Cell<Option<ReceiptProbe>> =
        const { std::cell::Cell::new(None) };
    static RECEIPT_PROBE_RESULT: std::cell::RefCell<ReceiptProbeResult> =
        std::cell::RefCell::new(ReceiptProbeResult::default());
}

fn run_with_receipt_probe(elf: &[u8], probe: ReceiptProbe) -> (HelloRun, ReceiptProbeResult) {
    RECEIPT_PROBE.with(|cell| cell.set(Some(probe)));
    let run = run_hello(elf);
    RECEIPT_PROBE.with(|cell| cell.set(None));
    (run, RECEIPT_PROBE_RESULT.with(|result| result.take()))
}

fn run_hello(elf: &[u8]) -> HelloRun {
    run_with_options(elf, None, None, None)
}

fn run_with_stdout_patch(elf: &[u8], patch: Option<u8>) -> HelloRun {
    run_with_options(elf, patch, None, None)
}

type CarrierSetup = Box<dyn FnOnce(&mut SoftCarrier)>;

fn run_with_options(
    elf: &[u8],
    patch: Option<u8>,
    execution_clock: Option<(std::num::NonZeroU64, u64)>,
    setup: Option<CarrierSetup>,
) -> HelloRun {
    let mut run = HelloRun {
        stdout: Vec::new(),
        stdout_at: Vec::new(),
        exit: None,
        exits: Vec::new(),
        failure: None,
    };
    if let Err(failure) = drive(elf, &mut run, patch, execution_clock, setup) {
        run.failure = Some(failure);
    }
    run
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
    {
        let owner = root
            .kernel()
            .ipc()
            .map_err(|error| format!("setup: x86 IPC authority {error:?}"))?;
        let table_map = carrier
            .custody()
            .ipc_table_map()
            .map_err(|error| format!("setup: x86 IPC table map {error}"))?;
        let zone_wake = carrier
            .custody()
            .carrier_zone_wake()
            .map_err(|error| format!("setup: x86 carrier zone wake {error}"))?;
        owner
            .bind_carrier_zone(zone_wake)
            .map_err(|_| "setup: x86 IPC authority already bound a carrier zone".to_owned())?;
        root.resources()
            .files()
            .publish_ipc(
                owner,
                carrick_kernel::kernel::objects::IpcTableMapBinding::Retained(table_map),
            )
            .map_err(|error| format!("setup: x86 IPC publication {error:?}"))?;
    }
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

fn drive(
    elf: &[u8],
    run: &mut HelloRun,
    patch: Option<u8>,
    execution_clock: Option<(std::num::NonZeroU64, u64)>,
    setup: Option<CarrierSetup>,
) -> Result<(), String> {
    let mut dispatcher = SyscallDispatcher::default();
    let reporter = carrick_kernel::compat::CompatReporter::default();
    let root = dispatcher
        .capture_one_task_context()
        .map_err(|error| format!("setup: issued root {error:?}"))?;
    let wait_service =
        carrick_kernel::kernel::continuation::CarrierWaitService::new(std::sync::Arc::new(
            carrick_kernel::kernel::Scheduler::new(std::sync::Arc::clone(root.kernel())),
        ));
    wait_service.serve_host_readiness();
    let mut carrier = boot_initial_mm(elf, &dispatcher, &root)?;
    run.exits.push("initial-MM admission".to_owned());
    if let Some((ticks_per_block, worker_blocks)) = execution_clock {
        let ceiling = carrier.trace().blocks.saturating_add(worker_blocks);
        carrier.set_execution_clock(ticks_per_block, ceiling);
    }
    if let Some(setup) = setup {
        setup(&mut carrier);
    }
    let parts = carrier
        .into_worker_parts()
        .map_err(|error| format!("worker hand-off: {error}"))?;
    let (root_state, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let mut lease = factory
        .claim(0)
        .map_err(|error| format!("root CPU claim: {error}"))?;
    let task = root_state.binding().task();
    let root_mm = root_state.binding().context().mm.raw();
    let pending_edits = || {
        factory
            .fixture_space_notification_revisions(
                carrick_sched_core::spaces::notification::SpaceWaitCause::PendingEdit,
            )
            .map_err(|error| format!("PendingEdit revisions: {error}"))
    };
    lease
        .cpu_mut()
        .load(root_state)
        .map_err(|error| format!("root load: {error}"))?;
    run.exits.push("root loaded".to_owned());
    // The run's stdio readiness authority, as the runtime executor binds it.
    let host_fds = BoundHostFds::from_stdio([0, 1, 2].map(|fd| {
        dispatcher
            .stdio_readiness(fd)
            .map(|readiness| match readiness {
                StdioReadiness::AlwaysWritable => StdioBinding::AlwaysWritable,
                StdioReadiness::Host(fd) => StdioBinding::Host(fd),
            })
    }))
    .map_err(|error| format!("setup: stdio readiness {error}"))?;
    let mut receipt_probe = RECEIPT_PROBE.with(|cell| cell.get());
    let mut held_receipt = None;
    let mut double_held = None;
    for _ in 0..MAX_EXITS {
        let stopped = lease
            .fixture_run_loaded(task)
            .map_err(|error| format!("run: {error}"))?;
        if let Some((held, value, serve_first)) = held_receipt.take() {
            if serve_first {
                // The seat must refuse to serve a receipt its stop no
                // longer admits, before the service runs.
                let mut served = false;
                let refusal = lease
                    .with_retained_forward(task, &held, |_| {
                        served = true;
                        Ok(())
                    })
                    .err()
                    .map(|error| error.to_string());
                RECEIPT_PROBE_RESULT.with(|result| {
                    result.borrow_mut().retained_stale = Some((refusal, served));
                });
            }
            // The guest ran since this receipt's stop: the seat must refuse
            // it without a frame write, and still serve the stop it holds.
            let stale = lease
                .complete_forward(task, held, value)
                .err()
                .map(|error| error.to_string());
            RECEIPT_PROBE_RESULT.with(|result| result.borrow_mut().stale = Some(stale));
        }
        if matches!(stopped.exit, CarrierRunExit::SyscallTrap)
            && matches!(receipt_probe, Some(ReceiptProbe::ReloadBeforeCapture))
        {
            let saved = lease
                .cpu_mut()
                .save_and_detach(task)
                .map_err(|error| format!("probe detach: {error}"))?;
            lease
                .cpu_mut()
                .load(saved)
                .map_err(|error| format!("probe reload: {error}"))?;
            let mut served = false;
            let refusal = lease
                .capture_forward(task, |_, _| {
                    served = true;
                    Ok(())
                })
                .err()
                .map(|error| error.to_string());
            RECEIPT_PROBE_RESULT.with(|result| {
                result.borrow_mut().reloaded = Some((refusal, served));
            });
            // The unserved stop's crossing is gone with its authority.
            return Ok(());
        }
        if matches!(stopped.exit, CarrierRunExit::SyscallTrap)
            && matches!(receipt_probe, Some(ReceiptProbe::FailedCapture))
        {
            let mut services = 0u32;
            let failure = lease
                .capture_forward(task, |_, _| -> Result<(), carrick_hal::TrapError> {
                    services += 1;
                    Err(carrick_x86_cpl0_host::cpl0_boot::fail(
                        "injected service failure",
                    ))
                })
                .err()
                .map(|error| error.to_string());
            let refusal = lease
                .capture_forward(task, |_, _| {
                    services += 1;
                    Ok(())
                })
                .map(|((), _receipt)| ())
                .err()
                .map(|error| error.to_string());
            RECEIPT_PROBE_RESULT.with(|result| {
                result.borrow_mut().failed = Some((failure, refusal, services));
            });
            // The failed service spent the stop; its frame stays unanswered.
            return Ok(());
        }
        match stopped.exit {
            CarrierRunExit::SyscallTrap => {
                let (value, token) = lease
                    .capture_forward(task, |venue, frame| {
                        // Host-bound poll readiness (std's startup probe of
                        // fds 0-2) through the shared carrier service.
                        let now = std::time::Instant::now();
                        match ReadinessCrossing::decode(frame, || now)? {
                            ReadinessCrossing::Other => {}
                            ReadinessCrossing::Refused(errno) => {
                                return Ok(Ok((frame.rax, errno.guest_retval())));
                            }
                            ReadinessCrossing::Request(request) => {
                                return Ok(
                                    match sample_host_readiness(venue, &request, &host_fds)? {
                                        HostReadinessStep::Ready(value) => Ok((frame.rax, value)),
                                        HostReadinessStep::Wait(_) => match request.wait(now) {
                                            ReadinessWait::Expired => Ok((frame.rax, 0)),
                                            ReadinessWait::Until(timeout) => Err(format!(
                                                "unserved host readiness wait {timeout:?}: \
                                                 parking needs an execution lease"
                                            )),
                                        },
                                    },
                                );
                            }
                        }
                        if frame.rax == carrick_el1_abi::HostObjectWriteCrossing::NUMBER
                            && frame.rcx == carrick_el1_abi::HostObjectWriteCrossing::FRAME_TAG
                        {
                            let object =
                                carrick_el1_abi::HostObjectBinding::from_encoded(frame.rdi as u32)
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
                            if let Some(patch) = patch {
                                venue
                                    .write_bytes_raw(frame.rsi, &[patch])
                                    .map_err(|error| {
                                        carrick_x86_cpl0_host::cpl0_boot::fail(error.to_string())
                                    })?;
                            }
                            return Ok(Ok((
                                frame.rax,
                                dispatcher.forward_stdio_bytes(object, &bytes),
                            )));
                        }
                        // A plain forwarded call takes the runtime executor's
                        // host route: normalize, then dispatch under the root.
                        let syscall = carrick_guest_mem::X8664SyscallFrame {
                            rax: frame.rax,
                            rdi: frame.rdi,
                            rsi: frame.rsi,
                            rdx: frame.rdx,
                            r10: frame.r10,
                            r8: frame.r8,
                            r9: frame.r9,
                        };
                        let SyscallNorm::Plain(raw) = X8664GuestArch::normalize_syscall(&syscall)
                        else {
                            return Ok(Err(format!("unserved arch_prctl forward {frame:?}")));
                        };
                        let request = carrick_kernel::dispatch::SyscallRequest::from_raw(raw)
                            .with_current_guest_sp(Some(frame.rsp));
                        let outcome = dispatcher
                            .dispatch(&root, request, venue, &reporter)
                            .map_err(|error| {
                                carrick_x86_cpl0_host::cpl0_boot::fail(error.to_string())
                            })?;
                        // Some root stdio writes are forwarded as the plain
                        // Linux syscall. Patch only after dispatch copied the
                        // original byte to stdout.
                        if let (Some(patch), DispatchOutcome::Returned { value: 1 }) =
                            (patch, &outcome)
                            && frame.rax == 1
                            && frame.rdi == 1
                            && frame.rdx == 1
                        {
                            venue
                                .write_bytes_raw(frame.rsi, &[patch])
                                .map_err(|error| {
                                    carrick_x86_cpl0_host::cpl0_boot::fail(error.to_string())
                                })?;
                        }
                        Ok(match outcome {
                            DispatchOutcome::Returned { value } => Ok((frame.rax, value)),
                            DispatchOutcome::Errno { errno } => {
                                Ok((frame.rax, errno.guest_retval()))
                            }
                            other => Err(format!(
                                "unserved forward outcome {other:?} for native {}",
                                raw.native_number.0
                            )),
                        })
                    })
                    .map_err(|error| format!("forward capture: {error}"))?;
                let (number, value) = value?;
                if let Some(stale) = double_held.take() {
                    let saved = lease
                        .cpu_mut()
                        .save_and_detach(task)
                        .map_err(|error| format!("probe detach: {error}"))?;
                    lease
                        .cpu_mut()
                        .load(saved)
                        .map_err(|error| format!("probe reload: {error}"))?;
                    lease
                        .complete_forward(task, token, value)
                        .map_err(|error| format!("forward completion: {error}"))?;
                    let refusal = lease
                        .complete_forward(task, stale, STALE_COMPLETION_VALUE)
                        .err()
                        .map(|error| error.to_string());
                    RECEIPT_PROBE_RESULT.with(|result| {
                        result.borrow_mut().spent_load = Some(refusal);
                    });
                    run.exits
                        .push(format!("forward {number:#x}={value} reloaded"));
                    continue;
                }
                match receipt_probe.take() {
                    Some(ReceiptProbe::RepeatCapture) => {
                        let mut served_again = false;
                        let refusal = lease
                            .capture_forward(task, |_, _| {
                                served_again = true;
                                Ok(())
                            })
                            .err()
                            .map(|error| error.to_string());
                        RECEIPT_PROBE_RESULT.with(|result| {
                            result.borrow_mut().repeat = Some((refusal, served_again));
                        });
                    }
                    Some(ReceiptProbe::HeldAcrossEntry) => {
                        held_receipt = Some((token, STALE_COMPLETION_VALUE, false));
                        run.exits.push(format!("forward {number:#x} held"));
                        continue;
                    }
                    Some(ReceiptProbe::RetainedServiceHeldAcrossEntry) => {
                        held_receipt = Some((token, STALE_COMPLETION_VALUE, true));
                        run.exits.push(format!("forward {number:#x} held"));
                        continue;
                    }
                    Some(ReceiptProbe::ReloadDischargesOne) => {
                        double_held = Some(token);
                        run.exits.push(format!("forward {number:#x} held"));
                        continue;
                    }
                    Some(ReceiptProbe::FailedCapture) => {
                        return Err("the failed-capture probe runs before capture".to_owned());
                    }
                    Some(ReceiptProbe::RetainedAcrossReload) => {
                        let saved = lease
                            .cpu_mut()
                            .save_and_detach(task)
                            .map_err(|error| format!("probe detach: {error}"))?;
                        lease
                            .cpu_mut()
                            .load(saved)
                            .map_err(|error| format!("probe reload: {error}"))?;
                        run.exits.push("reloaded".to_owned());
                    }
                    Some(ReceiptProbe::ReloadBeforeCapture) => {
                        return Err("the reload probe runs before capture".to_owned());
                    }
                    None => {}
                }
                lease
                    .complete_forward(task, token, value)
                    .map_err(|error| format!("forward completion: {error}"))?;
                run.exits.push(format!("forward {number:#x}={value}"));
            }
            CarrierRunExit::PhysicalDoorbell { port, .. } => {
                if port == carrick_x86::cpl0_entry::WORK_PORT {
                    WORK_DOORBELLS.with(|count| count.set(count.get() + 1));
                }
                let edits_before = if port == carrick_el1_abi::FORK_STOCK_PORT {
                    Some(pending_edits()?)
                } else {
                    None
                };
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
                        // The fork fixture's native host-file record is the
                        // child's stdout write. Use the dispatcher that owns
                        // the requesting ring task's retained file resources.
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
                    .map_err(|error| format!("doorbell {port:#x}: {error}"))?;
                if let Some(before) = edits_before {
                    let after = pending_edits()?;
                    let moved = |mm: std::num::NonZeroU64| {
                        let revision = |edits: &[(std::num::NonZeroU64, u64)]| {
                            edits.iter().find(|(key, _)| *key == mm).map(|(_, r)| *r)
                        };
                        matches!(
                            (revision(&before), revision(&after)),
                            (Some(b), Some(a)) if a > b
                        )
                    };
                    let root_moved = u64::from(moved(root_mm));
                    let other_moved =
                        u64::from(after.iter().any(|(mm, _)| *mm != root_mm && moved(*mm)));
                    FORK_STOCK_PENDING_EDITS.with(|count| {
                        let (root, other) = count.get();
                        count.set((root + root_moved, other + other_moved));
                    });
                }
                run.exits.push(format!("doorbell {port:#x}"));
                match status {
                    None => publish_worker_backings(&factory).map_err(|error| {
                        format!("slot publication after doorbell {port:#x}: {error}")
                    })?,
                    Some(PhysicalProcessExit::Exited(status)) => {
                        if status.kind() != carrick_sched_core::process::TerminationKind::Exited {
                            return Err(format!("terminated by signal {}", status.code()));
                        }
                        run.exit = Some(status.code() as i32);
                        run.stdout = dispatcher.stdout();
                        return Ok(());
                    }
                    Some(PhysicalProcessExit::RunFailed(cause)) => {
                        return Err(format!("run failed {cause}"));
                    }
                }
            }
            CarrierRunExit::Kick => run.exits.push("kick".to_owned()),
            CarrierRunExit::FaultDoorbellWord(first) => {
                let record = lease
                    .capture_fault_record(
                        carrick_x86_cpl0_host::carrier_cpu::StoppedSeat::Loaded(task),
                        first,
                    )
                    .map_err(|error| format!("fault record: {error}"))?;
                return Err(format!("guest fault {record:?}"));
            }
            other => return Err(format!("unexpected carrier exit {other:?}")),
        }
        let stdout = dispatcher.stdout();
        if stdout.len() > run.stdout.len() {
            run.stdout_at.push(Instant::now());
        }
        run.stdout = stdout;
    }
    Ok(())
}

/// A value no served forward of [`TWO_WRITES`] returns: a stale completion
/// that wrote its frame would hand it to the guest.
const STALE_COMPLETION_VALUE: i64 = -0x5a5a_0000_0000_0123;

/// One stop issues one crossing receipt (#3948 L4b, design §2.2): a second
/// `capture_forward` of the same stop is refused before its service runs,
/// and the refusal leaves the outstanding receipt and the seat intact, so
/// the first receipt completes and the run ends with its exact output.
#[test]
fn production_stop_refuses_a_second_forward_receipt_on_soft_cpu() {
    let (run, probe) = run_with_receipt_probe(&static_elf(TWO_WRITES), ReceiptProbe::RepeatCapture);
    println!("[production, repeat capture] {}", run.summary());
    let (refusal, served_again) = probe.repeat.expect("the first forward was probed");
    let refusal = refusal.expect("a stop issues one receipt: the second capture is refused");
    assert!(
        refusal.contains("already issued its receipt"),
        "refused for the issued stop, not another reason: {refusal}"
    );
    assert!(!served_again, "a refused capture runs no service");
    assert!(run.failure.is_none(), "{}", run.summary());
    assert_eq!(run.stdout, b"ab", "{}", run.summary());
    assert_eq!(run.exit, Some(0), "{}", run.summary());
}

/// A receipt held across a guest entry of its own seat is stale: its frame
/// is the guest's again. `complete_forward` refuses it without writing, the
/// stop the seat holds then issues and completes its own receipt, and the
/// run ends as the control does.
#[test]
fn production_stop_refuses_a_receipt_held_across_entry_on_soft_cpu() {
    let (run, probe) =
        run_with_receipt_probe(&static_elf(TWO_WRITES), ReceiptProbe::HeldAcrossEntry);
    println!("[production, held receipt] {}", run.summary());
    let refusal = probe
        .stale
        .expect("the held receipt was completed at the next stop")
        .expect("a receipt held across an entry is refused");
    assert!(
        refusal.contains("is stale"),
        "refused as stale, not for another reason: {refusal}"
    );
    assert!(run.failure.is_none(), "{}", run.summary());
    assert_eq!(run.stdout, b"ab", "{}", run.summary());
    assert_eq!(run.exit, Some(0), "{}", run.summary());
    let control = run_hello(&static_elf(TWO_WRITES));
    assert_eq!(
        (control.stdout.as_slice(), control.exit),
        (&b"ab"[..], Some(0)),
        "{}",
        control.summary()
    );
}

/// A load publishes no stop (#4048): a seat that gave up its task at an
/// unserved stop and loaded it again holds no crossing authority, so
/// `capture_forward` refuses before any service until the guest runs again.
#[test]
fn production_reloaded_seat_issues_no_receipt_before_it_runs_on_soft_cpu() {
    let (run, probe) =
        run_with_receipt_probe(&static_elf(TWO_WRITES), ReceiptProbe::ReloadBeforeCapture);
    println!("[production, reload before capture] {}", run.summary());
    assert!(run.failure.is_none(), "{}", run.summary());
    let (refusal, served) = probe.reloaded.expect("the first forward's stop was probed");
    let refusal = refusal.expect("a loaded seat that has not run holds no stop");
    assert!(
        refusal.contains("the seat holds no stop"),
        "refused for the missing stop, not another reason: {refusal}"
    );
    assert!(!served, "a refused capture runs no service");
    assert_eq!(run.stdout, b"", "nothing was served: {}", run.summary());
}

/// A retained receipt completes on its task's reloaded seat (#4048): the
/// seat gives the task up after issuing the first forward's receipt, loads
/// it again, and `complete_forward` commits the frame before any entry.
#[test]
fn production_retained_receipt_completes_on_its_reloaded_seat_on_soft_cpu() {
    let (run, _) =
        run_with_receipt_probe(&static_elf(TWO_WRITES), ReceiptProbe::RetainedAcrossReload);
    println!("[production, retained across reload] {}", run.summary());
    assert!(run.failure.is_none(), "{}", run.summary());
    assert!(
        run.exits.iter().any(|exit| exit == "reloaded"),
        "{}",
        run.summary()
    );
    assert_eq!(run.stdout, b"ab", "{}", run.summary());
    assert_eq!(run.exit, Some(0), "{}", run.summary());
}

/// A retained forward is served only on a receipt its seat still admits
/// (#4049 review P0-1): a receipt held across a guest entry of its own seat
/// is refused by `with_retained_forward` before its service runs. The
/// refusal spends nothing: `complete_forward` still refuses it as stale, the
/// current stop completes, and the run ends as the control does.
#[test]
fn production_retained_forward_refuses_a_receipt_held_across_entry_on_soft_cpu() {
    let (run, probe) = run_with_receipt_probe(
        &static_elf(TWO_WRITES),
        ReceiptProbe::RetainedServiceHeldAcrossEntry,
    );
    println!(
        "[production, retained service of a held receipt] {}",
        run.summary()
    );
    let (refusal, served) = probe
        .retained_stale
        .expect("the held receipt was offered for retained service");
    let refusal = refusal.expect("a receipt held across an entry serves nothing");
    assert!(
        refusal.contains("is stale"),
        "refused as stale, not for another reason: {refusal}"
    );
    assert!(!served, "a refused retained forward runs no service");
    let stale = probe
        .stale
        .expect("the held receipt was completed at the next stop")
        .expect("the held receipt stays stale");
    assert!(stale.contains("is stale"), "{stale}");
    assert!(run.failure.is_none(), "{}", run.summary());
    assert_eq!(run.stdout, b"ab", "{}", run.summary());
    assert_eq!(run.exit, Some(0), "{}", run.summary());
}

/// A stop's crossing authority moves into its receipt before any service
/// (#4049 review P0-2): a capture whose service fails has spent its stop,
/// so a second capture of the same stop is refused without running its
/// service. Nothing was served twice, or at all.
#[test]
fn production_failed_capture_spends_its_stop_on_soft_cpu() {
    let (run, probe) = run_with_receipt_probe(&static_elf(TWO_WRITES), ReceiptProbe::FailedCapture);
    println!("[production, failed capture] {}", run.summary());
    assert!(run.failure.is_none(), "{}", run.summary());
    let (failure, refusal, services) = probe.failed.expect("the first forward was probed");
    let failure = failure.expect("the service failure surfaces");
    assert!(failure.contains("injected service failure"), "{failure}");
    let refusal = refusal.expect("a stop whose service ran issues no second receipt");
    assert!(
        refusal.contains("already issued its receipt"),
        "refused for the spent stop, not another reason: {refusal}"
    );
    assert_eq!(services, 1, "the stop was served exactly once");
    assert_eq!(run.stdout, b"", "nothing was served: {}", run.summary());
}

/// One load completes at most one parked crossing (#4049 review P0-3): the
/// seat holds the first forward's receipt across an entry, issues the
/// second's, gives the task up and loads it again. The current receipt
/// completes, the stale one is refused before its frame write, and the run
/// ends with its exact output.
#[test]
fn production_reloaded_seat_discharges_one_receipt_on_soft_cpu() {
    let (run, probe) =
        run_with_receipt_probe(&static_elf(TWO_WRITES), ReceiptProbe::ReloadDischargesOne);
    println!("[production, two receipts on one load] {}", run.summary());
    let refusal = probe
        .spent_load
        .expect("both receipts were completed on one load")
        .expect("one load completes one parked crossing");
    assert!(
        refusal.contains("already completed its crossing"),
        "refused for the spent load, not another reason: {refusal}"
    );
    assert!(run.failure.is_none(), "{}", run.summary());
    assert_eq!(run.stdout, b"ab", "{}", run.summary());
    assert_eq!(run.exit, Some(0), "{}", run.summary());
}

#[test]
fn production_ring_runs_static_hello_to_exit_on_soft_cpu() {
    let run = run_hello(&static_elf(HELLO));
    println!("[production, static hello] {}", run.summary());
    assert!(run.failure.is_none(), "{}", run.summary());
    assert_eq!(run.stdout, b"hello\n", "{}", run.summary());
    assert_eq!(run.exit, Some(0), "{}", run.summary());
}

#[test]
fn production_soft_worker_enters_and_kicks_peer() {
    let dispatcher = SyscallDispatcher::default();
    let root = dispatcher.capture_one_task_context().expect("issued root");
    let carrier = boot_initial_mm(&static_elf(HELLO), &dispatcher, &root).expect("initial MM");
    let (_, factory) = carrier
        .into_worker_parts()
        .expect("worker hand-off")
        .into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let mut peer = factory.claim(1).expect("peer lease");
    let kick = carrick_vmm_soft::SoftKick::default();
    let armed = peer.arm_idle_kick(&kick).expect("arm peer kick");
    carrick_hal::VcpuKick::kick(&kick);
    let entry = peer.run_idle_peer(&armed);
    assert!(
        matches!(entry, Ok(CarrierRunExit::Kick)),
        "expected kicked peer exit, got {entry:?}"
    );
    let stopped = peer.stopped_idle_zone().expect("stopped soft peer zone");
    let (slot, current, installed) = stopped.proof_words();
    assert_eq!(slot.raw(), 1, "the proof view names this physical peer");
    assert_eq!(current, None, "no switched record on the unused soft peer");
    assert_eq!(installed, 0, "no address space on the unused soft peer");
}

#[test]
fn production_ring_xgetbv_matches_the_x86_64_v3_contract() {
    // xor ecx, ecx; xgetbv; mov edi, eax; mov eax, 231; syscall; ud2.
    let code = [
        0x31, 0xc9, 0x0f, 0x01, 0xd0, 0x89, 0xc7, 0xb8, 0xe7, 0, 0, 0, 0x0f, 0x05, 0x0f, 0x0b,
    ];
    let run = run_hello(&static_elf(&code));
    assert!(run.failure.is_none(), "{}", run.summary());
    assert_eq!(
        run.exit,
        Some(carrick_x86::XCR0_X86_64_V3_MASK as i32),
        "{}",
        run.summary()
    );
}

#[test]
fn production_ring_retranslates_a_code_page_written_through_forward_venue() {
    // Call the same leaf before and after the host writes to its immediate.
    // The stdout crossing records the original byte; exit_group uses the
    // value loaded by the second call to the translated leaf.
    let code = [
        0xe8, 0x28, 0, 0, 0, // call leaf
        0xbf, 1, 0, 0, 0, // mov edi, 1 (stdout)
        0x48, 0x8d, 0x35, 0x1d, 0, 0, 0, // lea rsi, [rip + leaf + 1]
        0xba, 1, 0, 0, 0, // mov edx, 1
        0xb8, 1, 0, 0, 0, // mov eax, 1 (write)
        0x0f, 0x05, // syscall
        0xe8, 0x0b, 0, 0, 0, // call leaf
        0x89, 0xc7, // mov edi, eax
        0xb8, 0xe7, 0, 0, 0, // mov eax, 231 (exit_group)
        0x0f, 0x05, // syscall
        0x0f, 0x0b, // ud2
        0xb8, 7, 0, 0, 0, 0xc3, // leaf: mov eax, 7; ret
    ];
    let mut elf = static_elf(&code);
    // PT_LOAD p_flags: user code is deliberately writable for this test.
    elf[68..72].copy_from_slice(&7u32.to_le_bytes());
    let run = run_with_stdout_patch(&elf, Some(9));
    assert!(run.failure.is_none(), "{}", run.summary());
    assert_eq!(run.stdout, [7], "{}", run.summary());
    assert_eq!(run.exit, Some(9), "{}", run.summary());
}

#[test]
fn production_ring_resumes_after_runtime_slot_install() {
    let run = run_hello(&static_elf(ANONYMOUS_HELLO));
    println!("[production, anonymous hello] {}", run.summary());
    assert!(
        run.exits.iter().any(|exit| exit == "doorbell 0xd1"),
        "{}",
        run.summary()
    );
    assert!(run.failure.is_none(), "{}", run.summary());
    assert_eq!(run.stdout, b"hello\n", "{}", run.summary());
    assert_eq!(run.exit, Some(0), "{}", run.summary());
}

fn run_compiled_entry_fixture(source: &str, flags: &[&str]) -> HelloRun {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(source);
    let name = source.file_stem().expect("fixture stem").to_string_lossy();
    let output =
        std::path::Path::new(env!("OUT_DIR")).join(format!("soft-{name}-{}", std::process::id()));
    x86_process_entry::compile_static_fixture(&source, &output, flags);
    let elf = std::fs::read(&output).expect("read compiled entry fixture");
    std::fs::remove_file(&output).expect("remove compiled entry fixture");
    run_hello(&elf)
}

#[test]
fn production_ring_runs_glibc_hello_to_exit_on_soft_cpu() {
    let run = run_compiled_entry_fixture("../carrick-cli/tests/fixtures/x86_glibc_hello.c", &[]);
    assert!(run.failure.is_none(), "{}", run.summary());
    assert_eq!(run.stdout, b"hello, x86_64 world\n", "{}", run.summary());
    assert_eq!(run.exit, Some(0), "{}", run.summary());
}

#[test]
fn production_ring_clears_first_user_registers_on_soft_cpu() {
    let run = run_compiled_entry_fixture("tests/fixtures/x86_entry_registers.S", &["-nostdlib"]);
    assert!(run.failure.is_none(), "{}", run.summary());
    assert_eq!(run.exit, Some(0), "{}", run.summary());

    let registers = [
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "r8", "r9", "r10", "r11", "r12", "r13",
        "r14", "r15", "rflags",
    ];
    assert_eq!(run.stdout.len(), registers.len() * 8, "{}", run.summary());
    for (register, bytes) in registers.into_iter().zip(run.stdout.chunks_exact(8)) {
        let value = u64::from_le_bytes(bytes.try_into().expect("register width"));
        let expected = if register == "rflags" { 0x202 } else { 0 };
        assert_eq!(value, expected, "first user {register} = {value:#x}");
    }
}

/// The bhyve/KVM M2 static musl hello exercises stdio readiness and the
/// runtime slot refresh through the production soft ring.
#[test]
#[ignore = "requires the separately built musl hello fixture from just test-kvm"]
fn production_ring_runs_musl_hello_to_exit_on_soft_cpu() {
    let elf = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../carrick-vmm-bhyve/fixtures/hello-x86_64/target/x86_64-unknown-linux-musl/release/carrick-hello-x86_64"
    ))
    .expect("musl hello fixture");
    let run = run_hello(&elf);
    println!("[production, musl hello] {}", run.summary());
    assert!(run.failure.is_none(), "{}", run.summary());
    assert_eq!(run.stdout, b"hello, x86_64 world\n", "{}", run.summary());
    assert_eq!(run.exit, Some(0), "{}", run.summary());
}

fn assemble_static_fixture(name: &str, source: &str, flags: &[&str]) -> Vec<u8> {
    let output =
        std::path::Path::new(env!("OUT_DIR")).join(format!("soft-{name}-{}", std::process::id()));
    let assembled = std::process::Command::new("timeout")
        .args([
            "10",
            "cc",
            "-nostdlib",
            "-static",
            "-no-pie",
            "-Wl,--build-id=none",
        ])
        .args(flags)
        .arg(source)
        .arg("-o")
        .arg(&output)
        .output()
        .expect("assemble static fixture");
    assert!(
        assembled.status.success(),
        "{}",
        String::from_utf8_lossy(&assembled.stderr)
    );
    let elf = std::fs::read(&output).expect("read assembled static fixture");
    std::fs::remove_file(output).expect("remove assembled static fixture");
    elf
}

#[test]
fn production_ring_forked_child_writes_and_is_reaped() {
    let elf = assemble_static_fixture(
        "fork",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../carrick-cli/tests/fixtures/x86_forked_child_stdout.S"
        ),
        &[],
    );
    let run = run_hello(&elf);
    assert!(run.failure.is_none(), "{}", run.summary());
    assert_eq!(run.stdout, b"E", "{}", run.summary());
    assert_eq!(run.exit, Some(7), "{}", run.summary());
}

/// Soft blocks slot 0 may retire, after the initial-MM admission, to run
/// eight rounds of fork, child exit and `wait4` (`fork_rounds.S`).
///
/// The contract `kernel.x86.fork-table-cost` (#3644): a fork prepare loads,
/// verifies and stores every word of the parent's page tables, and the CPL0
/// descriptor window admits a table page once, never once a word. Measured
/// on this fixture: 2.83 million blocks with the per-page admission, and
/// between 5 and 6 million when every word is decided from the grant, boot
/// root and extent spans (origin/main 9f376ca86).
///
/// #3894: the fork census, copy, publish verification and stores touch a
/// resident table page's words inline (`LiveDescriptorWords::
/// resident_table_page`), with no out-of-line call per word; the copy also
/// makes no `copy_entry` call for an empty entry (the census still calls
/// `census_entry` for one): between 1.65 and 1.75 million blocks (2.83
/// million on origin/main a42db3786, where each word's call and return left
/// translated code).
const FORK_ROUNDS_BLOCK_BUDGET: u64 = 1_850_000;

/// The cost contract for a fork's page-table work on the soft x86 carrier,
/// through the production CPL0 image: a run past the budget stops as
/// `StepBudget` and fails here.
#[test]
fn production_ring_fork_rounds_fit_their_block_budget() {
    let elf = assemble_static_fixture(
        "fork-rounds",
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/fork_rounds.S"),
        &[],
    );
    // Keep this witness's historical 100 ns progress floor so the budget is
    // the only thing this run changes; production now uses one tick a block.
    let ticks_per_block =
        std::num::NonZeroU64::new(carrick_vmm_soft::carrier::SOFT_TSC_HZ / 10_000_000)
            .expect("historical 100 ns per block");
    let run = run_with_options(
        &elf,
        None,
        Some((ticks_per_block, FORK_ROUNDS_BLOCK_BUDGET)),
        None,
    );
    assert!(run.failure.is_none(), "{}", run.summary());
    assert!(run.stdout.is_empty(), "{}", run.summary());
    assert_eq!(run.exit, Some(7), "{}", run.summary());
}

/// Each of `fork_rounds.S`'s eight forks settles its stock loan through the
/// production fork-stock crossing, whose settlement publishes the
/// `PendingEdit` release a `ForkLoanPending` settlement waits for: on the
/// parent's MM and on the committed child's
/// (`X86ForkStockCrossing::publish_settled`).
#[test]
fn production_ring_fork_commits_publish_parent_and_child_pending_edits() {
    // Its own output name: the budget test assembles the same source in
    // parallel, and the shared name let one remove the other's file.
    let elf = assemble_static_fixture(
        "fork-rounds-pending-edits",
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/fork_rounds.S"),
        &[],
    );
    FORK_STOCK_PENDING_EDITS.with(|count| count.set((0, 0)));
    let run = run_hello(&elf);
    assert!(run.failure.is_none(), "{}", run.summary());
    assert_eq!(run.exit, Some(7), "{}", run.summary());
    let (root, child) = FORK_STOCK_PENDING_EDITS.with(std::cell::Cell::get);
    assert_eq!(
        (root, child),
        (8, 8),
        "each of 8 settled fork commits must publish PendingEdit on the parent \
         and on its committed child (fork-stock doorbells that moved them)"
    );
}

#[test]
fn production_ring_non_last_threads_raw_exit() {
    let elf = assemble_static_fixture(
        "raw-exit",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../carrick-vmm-kvm/tests/fixtures/native_robust_raw_exit.S"
        ),
        &["-DTWO_LIVE"],
    );
    let run = run_hello(&elf);
    assert!(run.failure.is_none(), "{}", run.summary());
    assert!(run.stdout.is_empty(), "{}", run.summary());
    assert_eq!(run.exit, Some(0), "{}", run.summary());
}

#[test]
fn production_ring_nanosleep_waits_on_host() {
    let elf = assemble_static_fixture(
        "nanosleep",
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/nanosleep.S"),
        &[],
    );
    let run = run_hello(&elf);
    assert!(run.failure.is_none(), "{}", run.summary());
    assert_eq!(run.stdout, b"SE", "{}", run.summary());
    assert_eq!(run.exit, Some(0), "{}", run.summary());
    let [start, end] = run.stdout_at.as_slice() else {
        panic!("expected separate sleep markers: {}", run.summary());
    };
    let elapsed = *end - *start;
    println!("[production, nanosleep] {elapsed:?} between host markers");
    // Exclude boot and teardown. The markers bracket the full guest wait.
    assert!(
        (Duration::from_millis(200)..Duration::from_secs(10)).contains(&elapsed),
        "200 ms nanosleep took {elapsed:?} on the host"
    );
}

/// Deterministic VM-free slice-start witness on the production CPL0 entry
/// point: at 50 us per block (100,000 ticks at 2 GHz, or 40 blocks per 2 ms
/// slice), starting the slice before the ~140-block CPL0 return preparation,
/// arming a 1 ms retry before rotation, or leaving an expired xAPIC timer IRR
/// vector latched across scheduler entry expires in CPL0 before user
/// instructions retire; starting the slice immediately before the IRET stub
/// lets the two-thread worker retire its multi-slice user loop and raw exit
/// inside 200,000 worker blocks.
#[test]
fn production_ring_slice_starts_after_cpl0_return_preparation() {
    let elf = assemble_static_fixture(
        "slice-return",
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/slice_return.S"),
        &[],
    );
    let ticks_per_block =
        std::num::NonZeroU64::new(carrick_vmm_soft::carrier::SOFT_TSC_HZ / 20_000)
            .expect("50 us per block");
    let run = run_with_options(&elf, None, Some((ticks_per_block, 200_000)), None);
    assert!(run.failure.is_none(), "{}", run.summary());
    assert!(run.stdout.is_empty(), "{}", run.summary());
    assert_eq!(run.exit, Some(0), "{}", run.summary());
}

/// The worker cannot exit until the queued leader runs on its slot and
/// writes the release word. Every two CPL3 blocks the worker enters CPL0.
#[test]
fn production_ring_slice_preempts_a_syscall_poller() {
    let elf = assemble_static_fixture(
        "slice-syscall-poller",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/slice_busy_once.S"
        ),
        &["-DSYSCALL_POLLER"],
    );
    let ticks_per_block =
        std::num::NonZeroU64::new(carrick_vmm_soft::carrier::SOFT_TSC_HZ / 20_000)
            .expect("50 us per block");
    let run = run_with_options(&elf, None, Some((ticks_per_block, 200_000)), None);
    assert!(run.failure.is_none(), "{}", run.summary());
    assert!(run.stdout.is_empty(), "{}", run.summary());
    assert_eq!(run.exit, Some(0), "{}", run.summary());
}

/// Deterministic VM-free "Busy once, then success" witness on the production
/// CPL0 `signal_irq_return` path: while the worker spins in CPL3 with the
/// homed leader queued on slot 0 (`queued() == 1`), hold the head record's
/// claim as `Claim::Queued { slot: 1, seq }` across one user-origin
/// `TIMER_VECTOR` (`0xe0`) interrupt (the window `steal_from` opens before
/// `remove_locked`, where `runnable_head(0)` returns `None`), then restore
/// `Claim::Queued { slot: 0, seq }` on `iretq`. The non-rotating branch must
/// re-arm the slice timer so the next slice interrupt preempts the polling
/// worker and runs the queued leader to exit 0.
#[test]
fn production_ring_rearms_slice_when_irq_return_head_is_busy_once() {
    let busy = run_busy_once_irq_return(false);
    let run = &busy.run;
    assert!(
        busy.released_once,
        "busy-once hold never engaged: {}",
        run.summary()
    );
    assert!(run.failure.is_none(), "{}", run.summary());
    assert_eq!(
        busy.user_blocks_before_rearmed_irq,
        8,
        "pending re-armed timer must interrupt at the eight-block post-return boundary: {}",
        run.summary()
    );
    assert!(
        busy.timer_irqs_after_hold >= 1,
        "expected re-armed slice timer interrupt after busy-once hold: {}",
        run.summary()
    );
    assert!(run.stdout.is_empty(), "{}", run.summary());
    assert_eq!(run.exit, Some(0), "{}", run.summary());
}

/// #3191, x86's interrupt return honours host work this CPU owes, as ARM's
/// `finish_interrupt` does. A timer expiry that a host claim overtook hands
/// its thread to the host through the completion chain and publishes host
/// work on the CPU (`expire_timers`); a return to user that ignores it
/// leaves the handoff waiting for the thread's next exit, which a CPL3
/// spinner may never take. The busy-once hold forces the non-rotating
/// `signal_irq_return` branch; the observer publishes CPU 0's host work at
/// that interrupt's entry, as the expiry does, and reads it at the `iretq`
/// to CPL3: the run loop must have served one `WORK_PORT` doorbell in
/// between, and the work must be gone.
#[test]
fn production_irq_return_crosses_to_the_host_for_owed_work() {
    let busy = run_busy_once_irq_return(true);
    let run = &busy.run;
    assert!(
        busy.released_once,
        "busy-once hold never engaged: {}",
        run.summary()
    );
    assert_eq!(
        busy.host_work_left_at_user_return,
        Some(false),
        "the interrupt returned to user with the host work it owed: {}",
        run.summary()
    );
    assert_eq!(
        busy.work_doorbells_before_user_return,
        Some(1),
        "the interrupt must cross to the host (`WORK_PORT`) once before its \
         return to user: {}",
        run.summary()
    );
    assert!(run.failure.is_none(), "{}", run.summary());
    assert_eq!(run.exit, Some(0), "{}", run.summary());
}

/// What one busy-once run ([`run_busy_once_irq_return`]) observed.
struct BusyOnce {
    run: HelloRun,
    released_once: bool,
    timer_irqs_after_hold: u64,
    user_blocks_before_rearmed_irq: u64,
    /// With `owe_host_work`: whether CPU 0 still owed the host work
    /// published at the held interrupt when that interrupt returned to user.
    host_work_left_at_user_return: Option<bool>,
    /// With `owe_host_work`: the `WORK_PORT` doorbells the host served
    /// between the held interrupt's entry and its return to user.
    work_doorbells_before_user_return: Option<u64>,
}

/// The busy-once run both witnesses above share; with `owe_host_work`, CPU
/// 0's host work is published at the held interrupt's entry.
fn run_busy_once_irq_return(owe_host_work: bool) -> BusyOnce {
    use carrick_sched_core::{Claim, ParkedContextWords, RecordId, SlotId, ZoneTables};
    use carrick_x86_cpl0_host::cpl0_boot::{
        Cpl0BootCarrier as _, PRODUCTION_METADATA_GPA, TASK_OFFSET,
    };
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    type SoftCpl0Zone = ZoneTables<ParkedContextWords>;

    let elf = assemble_static_fixture(
        // Each variant assembles its own copy: the tests run in parallel.
        if owe_host_work {
            "slice-busy-once-host-work"
        } else {
            "slice-busy-once"
        },
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/slice_busy_once.S"
        ),
        &[],
    );
    let ticks_per_block =
        std::num::NonZeroU64::new(carrick_vmm_soft::carrier::SOFT_TSC_HZ / 20_000)
            .expect("50 us per block");
    let released_once = Arc::new(AtomicBool::new(false));
    let timer_irqs_after_hold = Arc::new(AtomicU64::new(0));
    let user_blocks_before_rearmed_irq = Arc::new(AtomicU64::new(0));
    let setup_released = Arc::clone(&released_once);
    let setup_timer_irqs_after_hold = Arc::clone(&timer_irqs_after_hold);
    let setup_user_blocks = Arc::clone(&user_blocks_before_rearmed_irq);
    let host_work_left = Arc::new(std::sync::Mutex::new(None::<bool>));
    let setup_host_work_left = Arc::clone(&host_work_left);
    let work_doorbells = Arc::new(std::sync::Mutex::new(None::<u64>));
    let setup_doorbells = Arc::clone(&work_doorbells);

    let run = run_with_options(
        &elf,
        None,
        Some((ticks_per_block, 200_000)),
        Some(Box::new(move |carrier| {
            let ram = Arc::clone(carrier.custody().ram());
            let zone_bytes = std::mem::size_of::<SoftCpl0Zone>();
            let zone_pages = zone_bytes.next_multiple_of(4096);
            let (_, _, window_len) = ram
                .slot_windows()
                .into_iter()
                .find(|(base, _, _)| *base == PRODUCTION_METADATA_GPA)
                .expect("production metadata window");
            let zone_gpa = PRODUCTION_METADATA_GPA + (window_len - zone_pages) as u64;
            let zone_addr = ram
                .host_ptr(zone_gpa, zone_bytes)
                .expect("production CPL0 zone backing") as usize;
            let task_addr = ram
                .host_ptr(
                    PRODUCTION_METADATA_GPA + TASK_OFFSET,
                    std::mem::size_of::<carrick_el1_abi::CurrentTask>(),
                )
                .expect("CPU 0 current task") as usize;
            let slot0 = SlotId::new(0);
            let thief = SlotId::new(1);
            let mut held: Option<(RecordId, u32)> = None;
            let mut doorbells_at_hold = 0;

            carrier.set_step_observer(Box::new(move |before_cpl, after_cpl, highest_isr| {
                let _keep_ram_alive = &ram;
                // SAFETY: `ram` retains the aligned, boot-initialized zone for
                // this closure's lifetime; the soft vCPU is stopped between blocks.
                let zone = unsafe { &*(zone_addr as *const SoftCpl0Zone) };
                if before_cpl == 3
                    && after_cpl == 3
                    && setup_released.load(Ordering::Acquire)
                    && setup_timer_irqs_after_hold.load(Ordering::Acquire) == 0
                {
                    setup_user_blocks.fetch_add(1, Ordering::AcqRel);
                } else if before_cpl == 3
                    && after_cpl == 0
                    && highest_isr == Some(carrick_x86::interrupts::TIMER_VECTOR)
                {
                    if setup_released.load(Ordering::Acquire) {
                        setup_timer_irqs_after_hold.fetch_add(1, Ordering::AcqRel);
                        return;
                    }
                    if held.is_none()
                        && let Some(head) = zone.runnable_head(slot0)
                        && zone.record(head).home() == Some(slot0)
                    {
                        let Claim::Queued { slot, seq } = zone.record(head).claim() else {
                            panic!("runnable head must carry Queued claim");
                        };
                        assert_eq!(slot, slot0);
                        // SAFETY: `ZoneRecord` is `#[repr(C, align(64))]` with
                        // `claim: AtomicU64` at byte offset 0.
                        let claim_word = unsafe {
                            &*(std::ptr::from_ref(zone.record(head)).cast::<AtomicU64>())
                        };
                        claim_word
                            .compare_exchange(
                                Claim::Queued { slot: slot0, seq }.encode(),
                                Claim::Queued { slot: thief, seq }.encode(),
                                Ordering::SeqCst,
                                Ordering::SeqCst,
                            )
                            .expect("hold head claim away from slot 0");
                        assert!(
                            zone.runnable_head(slot0).is_none(),
                            "contended head must make runnable_head return None"
                        );
                        assert_ne!(
                            zone.slot(slot0).queued(),
                            0,
                            "slot 0 queue length must stay non-zero across the hold"
                        );
                        held = Some((head, seq));
                        if owe_host_work {
                            // SAFETY: `ram` retains CPU 0's boot-initialized
                            // current task for this closure's lifetime.
                            let task =
                                unsafe { &*(task_addr as *const carrick_el1_abi::CurrentTask) };
                            task.linux.mark_pending_host_work();
                            doorbells_at_hold = WORK_DOORBELLS.with(std::cell::Cell::get);
                        }
                    }
                } else if !owe_host_work && before_cpl == 0 && after_cpl == 0 && held.is_some() {
                    // Simulate ~100 us/block host translation/scheduling latency
                    // across the contended IRQ return path (including rearm_slice -> iretq).
                    std::thread::sleep(Duration::from_micros(100));
                } else if before_cpl == 0
                    && after_cpl == 3
                    && let Some((head, seq)) = held.take()
                {
                    // SAFETY: `ZoneRecord` is `#[repr(C, align(64))]` with
                    // `claim: AtomicU64` at byte offset 0.
                    let claim_word =
                        unsafe { &*(std::ptr::from_ref(zone.record(head)).cast::<AtomicU64>()) };
                    claim_word
                        .compare_exchange(
                            Claim::Queued { slot: thief, seq }.encode(),
                            Claim::Queued { slot: slot0, seq }.encode(),
                            Ordering::SeqCst,
                            Ordering::SeqCst,
                        )
                        .expect("restore head claim to slot 0");
                    assert_eq!(zone.runnable_head(slot0), Some(head));
                    if owe_host_work {
                        // SAFETY: as at the held interrupt's entry.
                        let task = unsafe { &*(task_addr as *const carrick_el1_abi::CurrentTask) };
                        *setup_host_work_left.lock().expect("host work sample") =
                            Some(task.linux.has_pending_host_work());
                        *setup_doorbells.lock().expect("doorbell sample") =
                            Some(WORK_DOORBELLS.with(std::cell::Cell::get) - doorbells_at_hold);
                    }
                    setup_released.store(true, Ordering::Release);
                }
            }));
        })),
    );
    let host_work_left_at_user_return = *host_work_left.lock().expect("host work sample");
    let work_doorbells_before_user_return = *work_doorbells.lock().expect("doorbell sample");
    BusyOnce {
        work_doorbells_before_user_return,
        run,
        released_once: released_once.load(Ordering::Acquire),
        timer_irqs_after_hold: timer_irqs_after_hold.load(Ordering::Acquire),
        user_blocks_before_rearmed_irq: user_blocks_before_rearmed_irq.load(Ordering::Acquire),
        host_work_left_at_user_return,
    }
}

#[test]
fn production_ring_resumes_after_retiring_a_child_slot() {
    let elf = assemble_static_fixture(
        "child-entropy",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../carrick-vmm-kvm/tests/fixtures/native_child_entropy.S"
        ),
        &[],
    );
    let run = run_hello(&elf);
    let retirement = format!("doorbell {:#x}", carrick_el1_abi::NATIVE_CHILD_RETIRE_PORT);
    assert!(run.exits.contains(&retirement), "{}", run.summary());
    assert!(run.failure.is_none(), "{}", run.summary());
    assert!(run.stdout.is_empty(), "{}", run.summary());
    assert_eq!(run.exit, Some(8), "{}", run.summary());
}

/// Run a locally built, trusted repository fixture through the same ring
/// and stopped-worker driver. The corpus runner invokes this independently
/// for each ELF so a failed assertion or blocked fixture leaves a result.
#[test]
#[ignore = "requires CARRICK_SOFT_FIXTURE to name a locally built in-tree ELF"]
fn production_ring_static_fixture_probe() {
    let path = std::env::var_os("CARRICK_SOFT_FIXTURE").expect("fixture path");
    let elf = std::fs::read(&path).expect("read static fixture");
    let run = run_hello(&elf);
    println!("[production, {path:?}] {}", run.summary());
    assert!(run.failure.is_none(), "{}", run.summary());
    assert!(run.exit.is_some(), "{}", run.summary());
}

/// Production x86_64 CPL0 `signal_irq_return` preemption witness (#3390):
/// drives the real compiled CPL0 image through a blocking pipe `read()` woken
/// by `tgkill(SIGUSR1)`, injects `TIMER_VECTOR` right at the `iretq` that
/// resumes the woken leader with the spinning worker queued as a runnable peer,
/// proves `signal_irq_return` rotates to the peer while preserving
/// `Handback::Signal`, and verifies the resumed leader restores its saved
/// frame (`%r13`), runs the `SIGUSR1` handler + `rt_sigreturn`, and replays
/// `read()` to `-EINTR` (`-4`).
#[test]
fn production_cpl0_signal_irq_return_preemption_before_pipe_read_replay_keeps_eintr() {
    use carrick_sched_core::{Handback, ParkedContextWords, RecordId, SlotId, ZoneTables};
    use carrick_x86_cpl0_host::cpl0_boot::{Cpl0BootCarrier as _, PRODUCTION_METADATA_GPA};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    type SoftCpl0Zone = ZoneTables<ParkedContextWords>;

    let elf = assemble_static_fixture(
        "irq-preempt-pipe-eintr",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/irq_preempt_pipe_eintr.S"
        ),
        &[],
    );
    let ticks_per_block =
        std::num::NonZeroU64::new(carrick_vmm_soft::carrier::SOFT_TSC_HZ / 20_000)
            .expect("50 us per block");
    let injected_once = Arc::new(AtomicBool::new(false));
    let entered_timer_irq = Arc::new(AtomicBool::new(false));
    let rotated_to_peer = Arc::new(AtomicBool::new(false));
    let signal_survived_rotation = Arc::new(AtomicBool::new(false));
    let obs_injected = Arc::clone(&injected_once);
    let obs_entered_irq = Arc::clone(&entered_timer_irq);
    let obs_rotated = Arc::clone(&rotated_to_peer);
    let obs_survived = Arc::clone(&signal_survived_rotation);

    let run = run_with_options(
        &elf,
        None,
        Some((ticks_per_block, 200_000)),
        Some(Box::new(move |carrier| {
            let ram = Arc::clone(carrier.custody().ram());
            let zone_bytes = std::mem::size_of::<SoftCpl0Zone>();
            let zone_pages = zone_bytes.next_multiple_of(4096);
            let (_, _, window_len) = ram
                .slot_windows()
                .into_iter()
                .find(|(base, _, _)| *base == PRODUCTION_METADATA_GPA)
                .expect("production metadata window");
            let zone_gpa = PRODUCTION_METADATA_GPA + (window_len - zone_pages) as u64;
            let zone_addr = ram
                .host_ptr(zone_gpa, zone_bytes)
                .expect("production CPL0 zone backing") as usize;
            let slot0 = SlotId::new(0);
            let mut preempted_leader: Option<RecordId> = None;

            carrier.set_step_irq_injector(Box::new(move |before_cpl, after_cpl, highest_isr| {
                let _keep_ram_alive = &ram;
                // SAFETY: `ram` retains the aligned, boot-initialized zone for
                // this closure's lifetime; the soft vCPU is stopped between blocks.
                let zone = unsafe { &*(zone_addr as *const SoftCpl0Zone) };
                if preempted_leader.is_none()
                    && before_cpl == 0
                    && after_cpl == 3
                    && let Some(current) = zone.slot(slot0).current()
                {
                    let rec = zone.record(current);
                    if rec.has_object_operation()
                        && !rec.service_parked()
                        && rec.handback() == Some(Handback::Signal)
                        && zone.runnable_head(slot0).is_some()
                    {
                        preempted_leader = Some(current);
                        obs_injected.store(true, Ordering::Release);
                        return Some(carrick_x86::interrupts::TIMER_VECTOR);
                    }
                } else if let Some(leader) = preempted_leader {
                    if before_cpl == 3
                        && after_cpl == 0
                        && highest_isr == Some(carrick_x86::interrupts::TIMER_VECTOR)
                    {
                        obs_entered_irq.store(true, Ordering::Release);
                    }
                    if obs_entered_irq.load(Ordering::Acquire)
                        && !obs_rotated.load(Ordering::Acquire)
                        && let Some(current) = zone.slot(slot0).current()
                        && current != leader
                    {
                        obs_rotated.store(true, Ordering::Release);
                        if zone.record(leader).handback() == Some(Handback::Signal) {
                            obs_survived.store(true, Ordering::Release);
                        }
                    }
                }
                None
            }));
        })),
    );

    assert!(
        injected_once.load(Ordering::Acquire),
        "observer never saw woken leader iretq with Handback::Signal and runnable peer: {}",
        run.summary()
    );
    assert!(
        entered_timer_irq.load(Ordering::Acquire),
        "injected TIMER_VECTOR did not enter CPL0 signal_irq_return: {}",
        run.summary()
    );
    assert!(
        rotated_to_peer.load(Ordering::Acquire),
        "CPL0 signal_irq_return did not rotate to the runnable peer: {}",
        run.summary()
    );
    assert!(
        signal_survived_rotation.load(Ordering::Acquire),
        "CPL0 signal_irq_return preemption overwrote Handback::Signal: {}",
        run.summary()
    );
    assert!(run.failure.is_none(), "{}", run.summary());
    assert!(run.stdout.is_empty(), "{}", run.summary());
    assert_eq!(run.exit, Some(0), "{}", run.summary());
}

#[test]
fn file_admission_busy_preserves_the_loaded_soft_cpu() {
    use carrick_hal::TrapError;

    let dispatcher = SyscallDispatcher::default();
    let root = dispatcher.capture_one_task_context().expect("issued root");
    let elf = static_elf(HELLO);
    let carrier = boot_initial_mm(&elf, &dispatcher, &root).expect("boot production CPL0");
    let (state, factory) = carrier
        .into_worker_parts()
        .expect("stopped worker handoff")
        .into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let binding = state.binding();
    let task = binding.task();
    let mut lease = factory.claim(0).expect("boot CPU");
    lease.cpu_mut().load(state).expect("load boot task");

    let refused = factory
        .with_stopped_file_tables(|_| lease.fixture_run_loaded(task))
        .expect("exclusive file admission");
    assert!(matches!(refused, Err(TrapError::ExecutionAdmissionBusy)));
    assert_eq!(
        lease.cpu_mut().loaded_binding(),
        Some(binding),
        "a pre-entry refusal must preserve the exact loaded binding",
    );
    let entry = lease
        .fixture_run_loaded(task)
        .expect("the same loaded CPU can enter after the holder releases");
    assert!(matches!(
        entry.exit,
        CarrierRunExit::SyscallTrap | CarrierRunExit::PhysicalDoorbell { .. }
    ));
}
