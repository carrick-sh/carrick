//! #4000 (#3948 L3c): one production-pool witness, for every CPL0 carrier,
//! that an x86 two-thread pipe + `epoll_pwait` wake is owned by the ring.
//!
//! x86 CPL0 tasks always run under their native process owner
//! (`carrick-x86-cpl0` `linux_personality.rs` passes `Some(process)`), so
//! the shared IPC owner in `carrick-el1-linux` (`serve_ipc_with_signals`
//! with `NativeIpcExecution`) parks and wakes every pipe and epoll
//! operation in ring and never hands one to the host: the host IPC
//! handback (`IPC_HANDBACK_NR`, `zone.rs` `ipc_handback_route`) is ARM's
//! route for host-owned tasks only. This witness proves the x86 half with
//! real values: the reader's record is enrolled on the zone wait before the
//! writer runs, the wake completes, no IPC call is forwarded to the host,
//! and the zone hands no thread to a host continuation.
//!
//! The driver is generic over the carrier, so the KVM row
//! (`cpl0_initial_mm`) and the soft x86 row (`cpl0_soft_pool`) run the same
//! body through the same entry, `try_run_prepared_cpl0_pool`.

#![allow(dead_code)]

use std::net::UdpSocket;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use carrick_kernel::dispatch::SyscallDispatcher;
use carrick_kernel::kernel::KernelContext;
use carrick_sched_core::{RecordId, ZONE_RECORDS};
use carrick_x86_cpl0_host::cpl0_boot::{
    META_GPA, ProductionCpl0Carrier, X86_CPL0_ZONE_OFFSET, X86Cpl0Zone,
};

/// Either exposed CPU (0 or 1) may run the root and its reader.
pub const ROOT_AFFINITY_ANY: u64 = 3;

/// The IPC calls this workload makes, by canonical ordinal: none may be
/// served by host forwarding.
pub const RING_IPC_ORDINALS: [(&str, usize); 6] = [
    ("pipe2", 59),
    ("epoll_create1", 20),
    ("epoll_ctl", 21),
    ("epoll_pwait", 22),
    ("read", 63),
    ("write", 64),
];

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/native_thread_pipe_epoll_wake.S"
);

fn assemble(gate_port: u16, tag: &str) -> Vec<u8> {
    let output = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "thread-pipe-epoll-{tag}-{}-{gate_port}",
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
        // The sockaddr port is network order; the assembler stores a
        // little-endian `.short`.
        .arg(format!("-DGATE_PORT={}", gate_port.swap_bytes()))
        .arg(FIXTURE)
        .arg("-o")
        .arg(&output)
        .output()
        .expect("assemble thread pipe epoll fixture");
    assert!(
        assembled.status.success(),
        "{}",
        String::from_utf8_lossy(&assembled.stderr)
    );
    let elf = std::fs::read(&output).expect("read assembled fixture");
    std::fs::remove_file(output).expect("remove assembled fixture");
    elf
}

/// Run the same source natively (no gate: the writer sleeps instead) and
/// require the success status, so the guest's verdict has an oracle.
pub fn native_oracle() {
    let elf = assemble(0, "oracle");
    let dir = tempfile::tempdir().expect("oracle directory");
    let oracle = dir.path().join("oracle");
    carrick_test_support::executable::write_executable_mode(&oracle, &elf, 0o700);
    let native = std::process::Command::new("timeout")
        .arg("10")
        .arg(&oracle)
        .status()
        .expect("bounded native oracle");
    assert_eq!(native.code(), Some(7), "native oracle: {native:?}");
}

/// The host gate the writer waits on, and the guest image that names it.
pub struct Gate {
    peer: UdpSocket,
    pub elf: Vec<u8>,
}

impl Gate {
    pub fn new() -> Self {
        let peer = UdpSocket::bind("127.0.0.1:0").expect("gate peer");
        peer.set_read_timeout(Some(Duration::from_secs(30)))
            .expect("gate read bound");
        let port = peer.local_addr().expect("gate address").port();
        let elf = assemble(port, "gated");
        Self { peer, elf }
    }
}

/// Real values read from the stopped run.
#[derive(Debug)]
pub struct RingIpcCensus {
    /// The reader's record was enrolled on an object wait (an adapter
    /// operation retained in ring) when the host opened the gate.
    pub enrolled_before_write: bool,
    /// Zone parks counted when the gate opened (any thread's, reported
    /// only): a park enrols under its wait guard and is counted after the
    /// guard drops (`carrick-core` `wait.rs`), so this zone-wide counter is
    /// not ordered with the enrolment the gate observes.
    pub parks_at_gate: u64,
    /// Zone parks and wakes counted at the end of the run.
    pub el1_parks: u64,
    pub el1_wakes: u64,
    /// Zone threads handed to a host continuation.
    pub host_handbacks: u64,
    /// `(name, host forwards, ring refusals)` for each
    /// [`RING_IPC_ORDINALS`] call: the forward from the stopped syscall
    /// counters, the refusal from the run's compat report.
    pub ipc_calls: Vec<(&'static str, u64, u64)>,
    /// Every counted ring refusal (ENOSYS) of the run.
    pub ring_refusals: u64,
}

fn zone_of(ram: &carrick_x86_cpl0_host::guest_ram::GuestRam) -> &X86Cpl0Zone {
    let ptr = ram
        .host_ptr(
            META_GPA + X86_CPL0_ZONE_OFFSET,
            std::mem::size_of::<X86Cpl0Zone>(),
        )
        .expect("retained initialized CPL0 zone");
    // SAFETY: boot initialized this aligned zone before the pool starts;
    // the caller's RAM owner retains it and every reader here is atomic.
    unsafe { &*ptr.cast::<X86Cpl0Zone>() }
}

/// Run `carrier` (booted with the [`Gate`]'s image bound) through the
/// shared production pool entry. A host thread opens the gate only once the
/// reader's record is enrolled on its zone wait, so the root's pipe write
/// must wake a reader the ring already parked. Asserts the guest's success
/// status, the enrollment, zero host forwards and refusals for every IPC
/// call, and zero host handbacks; returns the census.
pub fn two_thread_pipe_epoll_wake_stays_in_ring<C>(
    carrier: C,
    root: KernelContext,
    dispatcher: SyscallDispatcher,
    gate: Gate,
) -> RingIpcCensus
where
    C: ProductionCpl0Carrier + Send,
    carrick_runtime::prepare::PreparedCpl0PoolResult<C>: Send,
{
    assert_eq!(carrier.cpu_count(), 2, "two exposed CPUs");
    let ram = Arc::clone(carrier.custody().ram());
    let gate_ram = Arc::clone(&ram);
    let Gate { peer, elf: _ } = gate;
    let (outcome, gate_result) = std::thread::scope(|scope| {
        let gate = scope.spawn(move || {
            let mut tid = [0; 4];
            let (count, client) = peer.recv_from(&mut tid).expect("the writer's gate request");
            assert_eq!(count, tid.len());
            let tid = u64::from(u32::from_ne_bytes(tid));
            let zone = zone_of(&gate_ram);
            let deadline = Instant::now() + Duration::from_secs(10);
            let enrolled = loop {
                let enrolled = (1..ZONE_RECORDS as u32)
                    .filter_map(RecordId::from_raw)
                    .any(|id| {
                        let record = zone.record(id);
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
            let parks = zone.counters.el1_parks.load(Ordering::Acquire);
            assert_eq!(peer.send_to(b"g", client).expect("open the gate"), 1);
            (enrolled, parks)
        });
        let outcome =
            carrick_runtime::prepare::try_run_prepared_cpl0_pool(carrier, root, dispatcher, 256);
        (outcome, gate.join().expect("gate thread"))
    });
    let outcome = outcome.unwrap_or_else(|failure| panic!("ring IPC wake pool: {failure:?}"));
    let zone = zone_of(&ram);
    let counters = outcome
        .physical
        .syscall_counters()
        .expect("stopped syscall counters");
    let census = RingIpcCensus {
        enrolled_before_write: gate_result.0,
        parks_at_gate: gate_result.1,
        el1_parks: zone.counters.el1_parks.load(Ordering::Acquire),
        el1_wakes: zone.counters.el1_wakes.load(Ordering::Acquire),
        host_handbacks: zone.counters.host_handbacks.load(Ordering::Acquire),
        ipc_calls: RING_IPC_ORDINALS
            .iter()
            .map(|(name, ordinal)| {
                let refused = outcome
                    .run
                    .report
                    .ring_refused_syscalls
                    .iter()
                    .filter(|refusal| refusal.number == *ordinal as u64)
                    .map(|refusal| refusal.count)
                    .sum();
                (
                    *name,
                    counters.forwarded[*ordinal].load(Ordering::Acquire),
                    refused,
                )
            })
            .collect(),
        ring_refusals: outcome.run.report.summary.ring_refused_invocations,
    };
    println!("two-thread pipe epoll_pwait census: {census:?}");
    assert_eq!(
        outcome.run.exit_code, 7,
        "fixture stage (see native_thread_pipe_epoll_wake.S); {census:?}; run {:?}",
        outcome.run
    );
    // The park proof is the reader's own record (by tid) linked on a zone
    // object wait with its adapter operation retained, seen before the
    // gate opens the write; `el1_parks` only confirms a park was counted.
    assert!(
        census.enrolled_before_write && census.el1_parks >= 1,
        "the reader's epoll_pwait never parked on a zone wait before the write: {census:?}"
    );
    assert!(
        census.el1_wakes >= 1,
        "the ring never woke the parked reader: {census:?}"
    );
    let served_by_host: Vec<_> = census
        .ipc_calls
        .iter()
        .filter(|(_, forwarded, refused)| *forwarded != 0 || *refused != 0)
        .collect();
    assert!(
        served_by_host.is_empty(),
        "IPC calls the ring forwarded or refused (name, forwarded, refused): {served_by_host:?}"
    );
    assert_eq!(
        census.ring_refusals, 0,
        "the guest must run without ring refusals: {:?}",
        outcome.run.report.ring_refused_syscalls
    );
    assert_eq!(
        census.host_handbacks, 0,
        "an x86 zone thread was handed to a host continuation: {census:?}"
    );
    census
}
