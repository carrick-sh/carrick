//! #4010: one production-pool witness for every CPL0 carrier.
//!
//! `carrick_runtime::prepare::try_run_prepared_cpl0_pool` is the one pool
//! entry KVM and the soft x86 CPU share: the neutral pool owner picks each
//! worker's runnable or idle lane, the shared issuer
//! (`SettledIdleSlot::admit_source`) settles every stopped peer, and the
//! carrier supplies only CPU creation, entry, kicks and ISA frames. This
//! driver is generic over the carrier, so the KVM row
//! (`cpl0_initial_mm`) and the soft x86 row (`cpl0_soft_pool`) run the same
//! witness body through the same entry.
//!
//! The kick is the production one: the guest ignores SIGHUP, so a host
//! SIGHUP reaches it only as the pool's signal pump kicking every executor
//! (`ExecutorPool::host_signal_wake`). It lands while the idle peer's slot
//! still holds the forked child's switched native record.

#![allow(dead_code)]

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use carrick_kernel::dispatch::SyscallDispatcher;
use carrick_kernel::kernel::KernelContext;
use carrick_x86_cpl0_host::cpl0_boot::{
    Cpl0BootCarrier, InitialReservationLimits, InitialTaskBinding, ProductionCpl0Carrier,
};

/// Only the idle peer (CPU 1) may schedule the root once it leaves CPU 0;
/// its forked child inherits the mask, so EL1 queues it only there.
pub const ROOT_AFFINITY_IDLE_PEER: u64 = 2;

/// Assemble `fixtures/native_idle_peer_host_kick.S` with the child's spin
/// count: long enough that the host kick lands while it spins.
pub fn fixture(spin_count: u64) -> Vec<u8> {
    let source = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/native_idle_peer_host_kick.S"
    );
    let output = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "idle-peer-host-kick-{}-{spin_count}",
        std::process::id()
    ));
    let assembled = std::process::Command::new("timeout")
        .args([
            "10",
            "cc",
            "-nostdlib",
            "-static",
            "-no-pie",
            "-Wl,--build-id=none",
        ])
        .arg(format!("-DSPIN_COUNT={spin_count}"))
        .arg(source)
        .arg("-o")
        .arg(&output)
        .output()
        .expect("assemble host-kick fixture");
    assert!(
        assembled.status.success(),
        "{}",
        String::from_utf8_lossy(&assembled.stderr)
    );
    let elf = std::fs::read(&output).expect("read assembled fixture");
    std::fs::remove_file(output).expect("remove assembled fixture");
    elf
}

/// Bind the issued root on a booted carrier and load its initial MM: what
/// `prepare.rs` does before handing a carrier to the pool, minus the zone
/// and clock bindings the pool takes itself.
pub fn bind_and_load<C: Cpl0BootCarrier>(
    carrier: &mut C,
    root: &KernelContext,
    image: &carrick_mem::x86_initial_image::X86InitialImage<'_>,
    affinity: u64,
) {
    root.resources()
        .files()
        .publish_ipc(
            root.kernel().ipc().expect("IPC owner"),
            carrick_kernel::kernel::objects::IpcTableMapBinding::Retained(
                carrier
                    .custody()
                    .ipc_table_map()
                    .expect("retained descriptor map"),
            ),
        )
        .expect("publish exact table");
    root.kernel()
        .bind_initial_birth_source(
            carrier
                .custody()
                .birth_serial_source()
                .expect("stopped carrier source"),
        )
        .expect("bind initial carrier birth and MM source");
    carrier
        .custody_mut()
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
    carrick_x86_cpl0_host::cpl0_boot::load_guest_mm(
        carrier,
        image,
        &[],
        &[],
        InitialReservationLimits::UNLIMITED,
    )
    .expect("initial guest MM");
}

/// One `carrick::idle_proof` admission at the shared issuer.
#[derive(Debug, Default, Clone)]
pub struct IdleProofVerdict {
    pub sequence: u64,
    pub slot_id: Option<u64>,
    pub accepted: Option<bool>,
    pub current_present: Option<bool>,
    pub installed: Option<u64>,
}

impl tracing::field::Visit for IdleProofVerdict {
    fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
        match field.name() {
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

    fn record_debug(&mut self, _: &tracing::field::Field, _: &dyn std::fmt::Debug) {}
}

#[derive(Default)]
struct HostProbeCpu(Option<u64>);

impl tracing::field::Visit for HostProbeCpu {
    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        if field.name() == "cpu" {
            self.0 = Some(value);
        }
    }

    fn record_debug(&mut self, _: &tracing::field::Field, _: &dyn std::fmt::Debug) {}
}

/// Read-only recorder of the shared issuer's verdicts and the host
/// scheduler probes and takes, from the host kick on. A take on CPU 1 while
/// its last verdict refused the slot is a host load on an occupied slot.
#[derive(Clone, Default)]
struct IssuerRecorder {
    kicked: Arc<AtomicBool>,
    sequence: Arc<AtomicU64>,
    occupied_pending: Arc<AtomicBool>,
    occupied_takes: Arc<AtomicU64>,
    verdicts: Arc<Mutex<Vec<IdleProofVerdict>>>,
    host_probes: Arc<Mutex<Vec<(u64, u64)>>>,
}

impl tracing::Subscriber for IssuerRecorder {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.is_event()
            && matches!(
                metadata.target(),
                "carrick::idle_proof" | "carrick::scheduler_probe" | "carrick::scheduler_take"
            )
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        if !self.kicked.load(Ordering::Acquire) {
            return;
        }
        let sequence = self.sequence.fetch_add(1, Ordering::AcqRel);
        let target = event.metadata().target();
        if target == "carrick::idle_proof" {
            let mut verdict = IdleProofVerdict {
                sequence,
                ..IdleProofVerdict::default()
            };
            event.record(&mut verdict);
            if verdict.slot_id == Some(1) {
                self.occupied_pending
                    .store(verdict.accepted == Some(false), Ordering::Release);
            }
            self.verdicts.lock().expect("issuer verdicts").push(verdict);
            return;
        }
        let mut cpu = HostProbeCpu::default();
        event.record(&mut cpu);
        let Some(cpu) = cpu.0 else { return };
        if target == "carrick::scheduler_take" {
            if cpu == 1 && self.occupied_pending.load(Ordering::Acquire) {
                self.occupied_takes.fetch_add(1, Ordering::AcqRel);
            }
        } else {
            self.host_probes
                .lock()
                .expect("host probes")
                .push((sequence, cpu));
        }
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// Run `carrier` (booted with two CPUs, the host-kick fixture bound with
/// [`ROOT_AFFINITY_IDLE_PEER`]) through the shared production pool entry,
/// kick it with a real host SIGHUP once the child occupies the idle peer's
/// slot, and assert the shared settlement: the issuer refuses the occupied
/// slot (an owed guest KICK reentry), exposes the installed-space phase,
/// admits only a vacant slot, and CPU 1 neither probes nor takes host work
/// before then. Installs the process-global tracing subscriber, so callers
/// run it in a bounded child. Returns the slot-1 verdicts.
pub fn host_kick_on_occupied_idle_peer_settles<C>(
    carrier: C,
    root: KernelContext,
    dispatcher: SyscallDispatcher,
) -> Vec<IdleProofVerdict>
where
    C: ProductionCpl0Carrier + Send,
    carrick_runtime::prepare::PreparedCpl0PoolResult<C>: Send,
{
    assert_eq!(carrier.cpu_count(), 2, "two exposed CPUs");
    let ram = Arc::clone(carrier.custody().ram());
    let actual_runs = Arc::clone(carrier.custody().actual_run());
    let slot_state = move || {
        let ptr = ram
            .host_ptr(
                carrick_x86_cpl0_host::cpl0_boot::META_GPA
                    + carrick_x86_cpl0_host::cpl0_boot::X86_CPL0_ZONE_OFFSET,
                std::mem::size_of::<carrick_x86_cpl0_host::cpl0_boot::X86Cpl0Zone>(),
            )
            .expect("retained initialized CPL0 zone");
        // SAFETY: boot initialized this aligned zone before the pool starts;
        // the cloned RAM owner retains it and these readers are atomic.
        let zone = unsafe { &*ptr.cast::<carrick_x86_cpl0_host::cpl0_boot::X86Cpl0Zone>() };
        let slot = carrick_sched_core::SlotId::new(1);
        (zone.slot(slot).current(), zone.installed_space(slot))
    };
    let recorder = IssuerRecorder::default();
    tracing::subscriber::set_global_default(recorder.clone()).expect("one tracing subscriber");
    let (outcome, occupied) = std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            carrick_runtime::prepare::try_run_prepared_cpl0_pool(carrier, root, dispatcher, 64)
        });
        let deadline = Instant::now() + Duration::from_secs(60);
        let occupied = loop {
            let state = slot_state();
            if state.0.is_some() && state.1 != 0 && actual_runs[1].is_running() {
                break state;
            }
            assert!(
                !worker.is_finished() && Instant::now() < deadline,
                "native child never occupied the idle peer's slot: {state:?}"
            );
            std::thread::yield_now();
        };
        recorder.kicked.store(true, Ordering::Release);
        // SAFETY: the bounded child owns its process; the pool's signal pump
        // handles SIGHUP while the run is live and the guest ignores it.
        assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGHUP) }, 0);
        (worker.join().expect("pool worker"), occupied)
    });
    let outcome = outcome.unwrap_or_else(|failure| {
        panic!(
            "kicked production pool: {failure:?}; issuer verdicts: {:?}",
            recorder.verdicts.lock().expect("issuer verdicts")
        )
    });
    assert_eq!(outcome.run.exit_code, 7, "the spinning child's status");
    assert!(
        occupied.0.is_some() && occupied.1 != 0,
        "real occupied slot: {occupied:?}"
    );
    let verdicts: Vec<_> = recorder
        .verdicts
        .lock()
        .expect("issuer verdicts")
        .iter()
        .filter(|verdict| verdict.slot_id == Some(1))
        .cloned()
        .collect();
    println!("idle peer issuer verdicts after the host kick: {verdicts:?}");
    let first = verdicts
        .first()
        .unwrap_or_else(|| panic!("the kick never reached the shared issuer on CPU 1"));
    assert_eq!(
        (first.accepted, first.current_present, first.installed),
        (Some(false), Some(true), Some(occupied.1)),
        "the first post-kick verdict must refuse the occupied slot's exact words: {verdicts:?}"
    );
    assert!(
        verdicts.iter().any(|verdict| {
            verdict.accepted == Some(false)
                && verdict.current_present == Some(false)
                && verdict.installed.unwrap_or(0) != 0
        }),
        "the owed reentry must expose the installed-space phase: {verdicts:?}"
    );
    let vacant = verdicts
        .iter()
        .find(|verdict| verdict.accepted == Some(true))
        .unwrap_or_else(|| panic!("the re-entered peer never settled its slot: {verdicts:?}"));
    assert!(
        verdicts
            .iter()
            .filter(|verdict| verdict.accepted == Some(true))
            .all(|verdict| verdict.current_present == Some(false) && verdict.installed == Some(0)),
        "the shared issuer admitted an idle slot that was not vacant: {verdicts:?}"
    );
    let premature: Vec<_> = recorder
        .host_probes
        .lock()
        .expect("host probes")
        .iter()
        .copied()
        .filter(|(sequence, cpu)| {
            *cpu == 1 && *sequence > first.sequence && *sequence < vacant.sequence
        })
        .collect();
    assert!(
        premature.is_empty(),
        "CPU 1 probed the host scheduler before its slot was vacant: {premature:?}; {verdicts:?}"
    );
    assert_eq!(
        recorder.occupied_takes.load(Ordering::Acquire),
        0,
        "CPU 1 took a host task while its slot was occupied: {verdicts:?}"
    );
    verdicts
}
