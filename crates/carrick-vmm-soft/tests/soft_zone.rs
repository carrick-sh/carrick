//! Soft x86 in-guest zone parity witnesses (#2831).
//!
//! Verifies that the production CPL0 ring image on `SoftMachine` runs root
//! and spawned tasks inside the in-guest zone through `ProductionCpuLease::run_loaded`:
//! 1. Private futex timed wait expires on the soft xAPIC timer (`ETIMEDOUT`)
//!    with guest-measured `CLOCK_MONOTONIC` covering the full deadline and
//!    at least one unmasked APIC timer delivery.
//! 2. A kicked idle HLT exit re-enters and completes the parked timed wait
//!    using a controlled `TscClock` held below the deadline until the kick
//!    exit is observed.
//! 3. A host futex wake through `CarrierZoneWake` (`ZoneTables::wake` +
//!    `resched` MSI via `SoftVm::signal_msi` / `ApicCluster`) reaches a
//!    parked ring waiter.
//! 4. Two-thread `FUTEX_WAKE_PRIVATE` reaches a parked ring waiter without
//!    host forwarding (requiring `FUTEX_WAIT_PRIVATE == 0` and child
//!    acknowledgement after `FUTEX_WAKE_PRIVATE == 1`).

#![cfg(all(target_arch = "x86_64", target_os = "linux"))]
#![allow(clippy::expect_used, clippy::panic)]

use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};

use carrick_hal::VcpuKick;
use carrick_kernel::dispatch::SyscallDispatcher;
use carrick_kernel::kernel::KernelContext;
use carrick_sched_core::process::TerminationKind;
use carrick_sched_core::{BoundedSpin, RecordId, ZoneTables};
use carrick_softcpu_x86::{ApicNode, TscClock};
use carrick_vmm_soft::carrier::SOFT_TSC_HZ;
use carrick_vmm_soft::{SoftBootImage, SoftCarrier, SoftKick, publish_worker_backings};
use carrick_x86_cpl0_host::carrier_cpu::CarrierRunExit;
use carrick_x86_cpl0_host::cpl0_boot::{
    Cpl0BootCarrier, InitialReservationLimits, PhysicalProcessExit, initial_extent_bytes_for,
    load_guest_mm,
};

mod common;
use common::{bind_issued_root, inventory};

const PRODUCTION: &[u8] = include_bytes!(env!("CARRICK_X86_CPL0_IMAGE"));
const MAX_BLOCKS: u64 = 4_000_000;
const MAX_EXITS: usize = 512;
const LONG_WAIT_SECS: u64 = 60;

static FIXTURE_SEQ: AtomicUsize = AtomicUsize::new(0);

fn assemble_static_fixture(src: &str, name: &str) -> Vec<u8> {
    let seq = FIXTURE_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "carrick-soft-zone-{name}-{}-{seq}",
        std::process::id()
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .expect("exclusively create private fixture dir");
    let src_path = dir.join(format!("{name}.S"));
    let bin_path = dir.join(name);
    std::fs::write(&src_path, src).expect("write fixture source");

    let status = Command::new("cc")
        .args([
            "-nostdlib",
            "-static",
            "-no-pie",
            "-Wl,--build-id=none",
            "-o",
        ])
        .arg(&bin_path)
        .arg(&src_path)
        .status()
        .expect("run cc");
    assert!(status.success(), "cc failed for {name}");
    let bytes = std::fs::read(&bin_path).expect("read compiled fixture");
    let _ = std::fs::remove_dir_all(&dir);
    bytes
}

fn build_futex_wait_fixture(secs: u64, nsec: u64, min_elapsed_ns: u64) -> Vec<u8> {
    let src = format!(
        r#"    .text
    .globl _start
_start:
    # clock_gettime(CLOCK_MONOTONIC, &ts_before)
    mov $228, %rax
    mov $1, %edi
    lea ts_before(%rip), %rsi
    syscall
    test %rax, %rax
    jne .Lfail

    # futex(&futex_word, FUTEX_WAIT | FUTEX_PRIVATE_FLAG, 0, &timeout)
    mov $202, %rax
    lea futex_word(%rip), %rdi
    mov $128, %esi
    xor %edx, %edx
    lea timeout(%rip), %r10
    xor %r8d, %r8d
    xor %r9d, %r9d
    syscall
    cmp $-110, %rax              # must be -ETIMEDOUT
    jne .Lfail

    # clock_gettime(CLOCK_MONOTONIC, &ts_after)
    mov $228, %rax
    mov $1, %edi
    lea ts_after(%rip), %rsi
    syscall
    test %rax, %rax
    jne .Lfail

    # elapsed_ns = (after.sec - before.sec) * 1e9 + (after.nsec - before.nsec)
    mov ts_after(%rip), %rax
    sub ts_before(%rip), %rax
    imul $1000000000, %rax, %rax
    add ts_after+8(%rip), %rax
    sub ts_before+8(%rip), %rax
    mov ${min_elapsed_ns}, %rcx
    cmp %rcx, %rax
    jl .Lfail

    mov $110, %edi
    mov $231, %rax              # SYS_exit_group(110)
    syscall

.Lfail:
    mov $1, %edi
    mov $231, %rax
    syscall

    .data
    .align 8
futex_word:
    .long 0
    .long 0
timeout:
    .quad {secs}
    .quad {nsec}
ts_before:
    .quad 0
    .quad 0
ts_after:
    .quad 0
    .quad 0
"#
    );
    assemble_static_fixture(&src, "futex_wait_timeout")
}

fn build_host_wake_waiter_fixture() -> Vec<u8> {
    let src = r#"    .text
    .globl _start
_start:
    mov $202, %rax              # SYS_futex
    lea futex_word(%rip), %rdi
    mov $128, %esi              # FUTEX_WAIT | FUTEX_PRIVATE_FLAG
    xor %edx, %edx
    xor %r10d, %r10d            # NULL timeout: untimed parked wait
    xor %r8d, %r8d
    xor %r9d, %r9d
    syscall
    test %rax, %rax              # must return 0 (woken by host)
    jne .Lfail

    xor %edi, %edi
    mov $231, %rax              # SYS_exit_group(0)
    syscall

.Lfail:
    mov $1, %edi
    mov $231, %rax
    syscall

    .data
    .align 8
futex_word:
    .long 0
    .long 0
"#;
    assemble_static_fixture(src, "futex_host_wake")
}

/// Deterministic `TscClock` that holds guest time below a deadline until
/// explicitly advanced, preventing timer-vs-kick races under host load.
#[derive(Debug)]
struct ManualTscClock {
    tsc: AtomicU64,
    lock: Mutex<u64>,
    cv: Condvar,
    node: Mutex<Option<Weak<ApicNode>>>,
}

impl ManualTscClock {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            tsc: AtomicU64::new(0),
            lock: Mutex::new(0),
            cv: Condvar::new(),
            node: Mutex::new(None),
        })
    }

    fn advance_ns(&self, ns: u64, tsc_hz: u64) {
        let ticks = u128::from(ns).saturating_mul(u128::from(tsc_hz)) / 1_000_000_000;
        let next = self.tsc.fetch_add(ticks as u64, Ordering::SeqCst) + ticks as u64;
        if let Ok(mut guard) = self.lock.lock() {
            *guard = next;
            self.cv.notify_all();
        }
        if let Ok(guard) = self.node.lock()
            && let Some(node) = guard.as_ref().and_then(Weak::upgrade)
        {
            node.kick();
        }
    }
}

impl TscClock for ManualTscClock {
    fn now_tsc(&self, _tsc_hz: u64) -> u64 {
        self.tsc.load(Ordering::Acquire)
    }

    fn account_block(&self) {
        self.tsc.fetch_add(100, Ordering::Relaxed);
    }

    fn wait_until(
        &self,
        deadline_tsc: Option<u64>,
        _tsc_hz: u64,
        kick: &ApicNode,
        max_wait: Duration,
        ready: &dyn Fn() -> bool,
    ) -> bool {
        if ready() {
            return true;
        }
        if let Some(deadline) = deadline_tsc
            && self.tsc.load(Ordering::Acquire) >= deadline
        {
            return true;
        }
        let deadline_reached =
            || deadline_tsc.is_some_and(|deadline| self.tsc.load(Ordering::Acquire) >= deadline);
        let _ = self.cv;
        let bounded = max_wait.min(Duration::from_secs(10));
        kick.wait_for_event_enrolled(bounded, || ready() || deadline_reached(), || {})
    }

    fn register_node(&self, node: Weak<ApicNode>) {
        if let Ok(mut guard) = self.node.lock() {
            *guard = Some(node);
        }
    }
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

struct ZoneRunSummary {
    exit_code: i32,
    host_forwards: usize,
    kicks_observed: usize,
    timer_deliveries: u64,
    elapsed: Duration,
}

fn run_elf_in_zone_with(
    elf: &[u8],
    kick: SoftKick,
    clock: Option<Arc<dyn TscClock>>,
    on_kick: impl Fn(usize),
    on_carrier: impl FnOnce(&SoftCarrier),
) -> Result<ZoneRunSummary, String> {
    let dispatcher = SyscallDispatcher::default();
    let root = dispatcher
        .capture_one_task_context()
        .map_err(|error| format!("setup: issued root {error:?}"))?;
    let mut carrier = boot_initial_mm(elf, &dispatcher, &root)?;
    if let Some(clock) = clock {
        carrier.set_clock(clock);
    }
    on_carrier(&carrier);
    let parts = carrier
        .into_worker_parts()
        .map_err(|error| format!("worker hand-off: {error}"))?;
    let (root_state, factory) = parts.into_factory(carrick_kernel::dispatch::serve_native_entropy);
    let mut lease = factory
        .claim(0)
        .map_err(|error| format!("root CPU claim: {error}"))?;
    let task = root_state.binding().task();
    lease
        .cpu_mut()
        .load(root_state)
        .map_err(|error| format!("root load: {error}"))?;
    let armed = lease
        .arm_loaded_kick(task, &kick)
        .map_err(|error| format!("arm kick: {error}"))?;

    let start = Instant::now();
    let mut kicks_observed = 0usize;
    for _ in 0..MAX_EXITS {
        let stopped = lease
            .cpu_mut()
            .run_loaded(task, &armed)
            .map_err(|error| format!("run: {error}"))?;
        match stopped.exit {
            CarrierRunExit::SyscallTrap => {
                return Err("unexpected SyscallTrap (host forward) in soft_zone".to_owned());
            }
            CarrierRunExit::PhysicalDoorbell { port, .. } => {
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
                    .map_err(|error| format!("doorbell {port:#x}: {error}"))?;
                match status {
                    None => publish_worker_backings(&factory).map_err(|error| {
                        format!("slot publication after doorbell {port:#x}: {error}")
                    })?,
                    Some(PhysicalProcessExit::Exited(status)) => {
                        if status.kind() != TerminationKind::Exited {
                            return Err(format!("terminated by signal {}", status.code()));
                        }
                        return Ok(ZoneRunSummary {
                            exit_code: status.code() as i32,
                            host_forwards: 0,
                            kicks_observed,
                            timer_deliveries: kick.timer_deliveries(),
                            elapsed: start.elapsed(),
                        });
                    }
                    Some(PhysicalProcessExit::RunFailed(cause)) => {
                        return Err(format!("run failed {cause}"));
                    }
                }
            }
            CarrierRunExit::Kick => {
                kicks_observed += 1;
                on_kick(kicks_observed);
            }
            other => return Err(format!("unexpected carrier exit {other:?}")),
        }
    }
    Err(format!("exceeded MAX_EXITS ({MAX_EXITS}) without exit"))
}

#[test]
fn soft_zone_private_futex_timed_wait_expires_on_the_soft_apic_timer() {
    let elf = build_futex_wait_fixture(0, 100_000_000, 100_000_000);
    let clock = ManualTscClock::new();
    let clock_bg = Arc::clone(&clock);
    let kick = SoftKick::default();
    let kick_bg = kick.clone();
    let driver = std::thread::spawn(move || {
        let parked = kick_bg.wait_until_parked(Duration::from_secs(30));
        clock_bg.advance_ns(150_000_000, SOFT_TSC_HZ);
        assert!(parked, "vCPU did not park within 30s");
    });
    let summary = run_elf_in_zone_with(&elf, kick, Some(clock), |_| {}, |_| {})
        .expect("timed futex wait run");
    driver.join().expect("timer driver join");
    assert_eq!(summary.exit_code, 110, "expected ETIMEDOUT (110)");
    assert_eq!(summary.host_forwards, 0, "expected zero host forwards");
    assert!(
        summary.timer_deliveries >= 1,
        "expected APIC timer interrupt delivery, got {}",
        summary.timer_deliveries
    );
}

#[test]
fn soft_zone_kicked_idle_exit_returns_to_the_parked_timed_wait() {
    let elf = build_futex_wait_fixture(0, 100_000_000, 100_000_000);
    let clock = ManualTscClock::new();
    let clock_on_kick = Arc::clone(&clock);
    let kick = SoftKick::default();
    let kick_bg = kick.clone();
    let kicks_sent = Arc::new(AtomicUsize::new(0));
    let kicks_sent_bg = Arc::clone(&kicks_sent);

    let clock_fallback = Arc::clone(&clock);
    let kicker = std::thread::spawn(move || {
        let parked = kick_bg.wait_until_parked(Duration::from_secs(5));
        kick_bg.kick();
        if !parked {
            clock_fallback.advance_ns(150_000_000, SOFT_TSC_HZ);
        }
        assert!(parked, "vCPU did not park within 5s");
        kicks_sent_bg.fetch_add(1, Ordering::SeqCst);
    });

    let summary = run_elf_in_zone_with(
        &elf,
        kick,
        Some(clock),
        move |count| {
            if count == 1 {
                clock_on_kick.advance_ns(150_000_000, SOFT_TSC_HZ);
            }
        },
        |_| {},
    )
    .expect("kicked timed futex wait run");
    kicker.join().expect("kicker join");

    assert_eq!(summary.exit_code, 110, "expected ETIMEDOUT (110)");
    assert_eq!(summary.host_forwards, 0, "expected zero host forwards");
    assert!(
        kicks_sent.load(Ordering::SeqCst) >= 1 && summary.kicks_observed >= 1,
        "expected kick sent ({}) and observed ({})",
        kicks_sent.load(Ordering::SeqCst),
        summary.kicks_observed
    );
    assert!(
        summary.timer_deliveries >= 1,
        "expected APIC timer interrupt delivery after kick, got {}",
        summary.timer_deliveries
    );
}

#[test]
fn soft_zone_host_futex_wake_reaches_the_parked_ring_waiter() {
    let elf = build_host_wake_waiter_fixture();
    let kick = SoftKick::default();
    let kick_bg = kick.clone();
    let host_wake_handle = Mutex::new(None);
    let woken_count = Arc::new(AtomicUsize::new(0));
    let woken_count_bg = Arc::clone(&woken_count);

    let summary = run_elf_in_zone_with(
        &elf,
        kick,
        None,
        |_| {},
        |carrier| {
            let zone = carrier
                .custody()
                .carrier_zone_wake()
                .expect("carrier zone wake domain");
            let handle = std::thread::spawn(move || {
                assert!(
                    kick_bg.wait_until_parked(Duration::from_secs(5)),
                    "vCPU did not park within 5s"
                );
                let deadline = Instant::now() + Duration::from_secs(5);
                let (mm, uaddr) = loop {
                    let found = (1..carrick_sched_core::ZONE_RECORDS as u32)
                        .filter_map(RecordId::from_raw)
                        .find_map(|id| {
                            let snap = zone
                                .zone()
                                .parked_futex_snapshot(zone.zone().record_ref(id))?;
                            Some((snap.mm, snap.scheduler_address))
                        });
                    if let Some(found) = found {
                        break found;
                    }
                    assert!(
                        Instant::now() < deadline,
                        "guest futex waiter never enrolled in ZoneTables"
                    );
                    std::thread::yield_now();
                };
                let bucket = ZoneTables::bucket_of(mm, uaddr);
                let guard = zone
                    .zone()
                    .lock(bucket, &BoundedSpin(0))
                    .expect("lock futex bucket");
                let passes = carrick_sched_core::OwedPasses::new();
                let mut placements = Vec::new();
                let count = zone.zone().wake_host(
                    guard,
                    mm,
                    uaddr,
                    u32::MAX,
                    1,
                    true,
                    &mut |_| {},
                    &mut |placement| placements.push(placement),
                    &passes,
                );
                passes.deliver(|slot| zone.resched(slot));
                for placement in placements {
                    if placement.resched {
                        zone.resched(placement.slot);
                    }
                }
                assert!(
                    zone.take_undelivered().is_none(),
                    "reschedule MSI to slot 0 failed"
                );
                woken_count_bg.store(count as usize, Ordering::SeqCst);
            });
            *host_wake_handle.lock().unwrap() = Some(handle);
        },
    )
    .expect("host futex wake run");

    host_wake_handle
        .into_inner()
        .unwrap()
        .expect("waker thread")
        .join()
        .expect("waker join");

    assert_eq!(
        woken_count.load(Ordering::SeqCst),
        1,
        "expected host wake to find 1 parked waiter"
    );
    assert_eq!(summary.exit_code, 0, "expected clean exit 0");
    assert_eq!(summary.host_forwards, 0, "expected zero host forwards");
    assert!(
        summary.elapsed < Duration::from_secs(LONG_WAIT_SECS),
        "elapsed {:?} should wake before {}s timeout",
        summary.elapsed,
        LONG_WAIT_SECS
    );
}

#[test]
fn soft_zone_two_thread_futex_wake_reaches_the_parked_ring_waiter() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/two_thread_wake.S");
    let src_str = std::fs::read_to_string(&src).expect("read two_thread_wake.S");
    let elf = assemble_static_fixture(&src_str, "two_thread_wake");
    let kick = SoftKick::default();
    let summary =
        run_elf_in_zone_with(&elf, kick, None, |_| {}, |_| {}).expect("two_thread_wake run");
    assert_eq!(summary.exit_code, 0, "expected clean exit 0");
    assert_eq!(summary.host_forwards, 0, "expected zero host forwards");
    assert!(
        summary.elapsed < Duration::from_secs(LONG_WAIT_SECS),
        "elapsed {:?} should wake before {}s timeout",
        summary.elapsed,
        LONG_WAIT_SECS
    );
}
