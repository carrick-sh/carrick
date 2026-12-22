use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use carrick_hal::{InGuestFlag, ThreadId, VcpuRegistrationEnrollment, VcpuRegistry};

use super::*;
use crate::kernel::{Kernel, KernelContext, RootBootstrap};

fn bootstrap_thread(pid: i32) -> (Arc<Kernel>, KernelContext) {
    let input = RootBootstrap::for_reference_model(
        pid,
        ThreadId::synthetic_for_tests(pid),
        "root".to_owned(),
    )
    .expect("bootstrap input");
    Kernel::bootstrap_root(input).expect("kernel")
}

fn mm(raw: u64) -> MmId {
    MmId::from_registry_allocation(std::num::NonZeroU64::new(raw).unwrap())
}

/// `kernel.mm.address-space-occupancy`: EL1 changes the shared word,
/// independently of the loaded host task. Unload must clear that word and
/// release the host port before the next task installs on this vCPU.
#[test]
fn el1_switch_then_host_unload_allows_another_mm_on_the_slot() {
    let table = Box::leak(Box::new(Occupancy::new()));
    let slot = HostExecutionSlot::allocate().unwrap();
    let vcpu = Vcpu::new(42_301);
    let install = |space| {
        MmOccupancy::install_in(
            table,
            slot.slot(),
            space,
            &fence(),
            PauseEndpoint::Registered {
                registry: vcpu.registry.clone(),
                tid: vcpu.tid,
            },
        )
    };
    for switched in [false, true] {
        let owner = install(mm(42_302)).unwrap();
        if switched {
            assert!(table.switch(slot.slot(), key(mm(42_302)), key(mm(42_303))));
        }
        assert!(matches!(
            install(mm(42_304)),
            Err(MmOccupancyError::SlotBusy { .. })
        ));
        drop(owner);
        assert_eq!(table.running_raw(slot.slot()), 0);
        let next = install(mm(42_304)).unwrap();
        drop(next);
        assert_eq!(table.running_raw(slot.slot()), 0);
    }
}

/// A successor waits on the exact owner's release, without replacing its
/// pause endpoint or polling the slot. The two barriers force the prior host
/// admission to remain live after the successor has subscribed.
#[test]
fn delayed_unload_wakes_successor_slot_admission() {
    let slot = HostExecutionSlot::allocate().unwrap();
    let previous = mm(42_320);
    let successor = mm(42_321);
    let previous_fence = fence();
    let successor_fence = fence();
    let (occupied_tx, occupied_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let wake_count = Arc::new(AtomicUsize::new(0));

    std::thread::scope(|scope| {
        let slot_ref = &slot;
        let owner_thread = scope.spawn(move || {
            let vcpu = Vcpu::new(42_322);
            let owner = vcpu.occupy(slot_ref, previous, &previous_fence).unwrap();
            occupied_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            drop(owner);
        });
        occupied_rx.recv().unwrap();
        let vcpu = Vcpu::new(42_323);
        assert!(matches!(
            vcpu.occupy(&slot, successor, &successor_fence),
            Err(MmOccupancyError::SlotBusy { .. })
        ));
        let wakes = Arc::clone(&wake_count);
        let enrollment = subscribe_slot_vacancy(
            slot.slot(),
            Arc::new(move || {
                wakes.fetch_add(1, Ordering::SeqCst);
            }),
        );
        let SlotVacancyEnrollment::Waiting(_subscription) = enrollment else {
            panic!("the delayed owner still holds its slot");
        };
        assert_eq!(wake_count.load(Ordering::SeqCst), 0);
        release_tx.send(()).unwrap();
        owner_thread.join().unwrap();
        assert_eq!(wake_count.load(Ordering::SeqCst), 1);
        let next = vcpu.occupy(&slot, successor, &successor_fence).unwrap();
        assert_eq!(next.mm(), successor);
        drop(next);
    });
}

#[test]
fn release_before_subscription_is_observed_as_vacant() {
    let slot = HostExecutionSlot::allocate().unwrap();
    let vcpu = Vcpu::new(42_325);
    let owner = vcpu.occupy(&slot, mm(42_326), &fence()).unwrap();
    drop(owner);
    let wake_count = Arc::new(AtomicUsize::new(0));
    let wakes = Arc::clone(&wake_count);
    assert!(matches!(
        subscribe_slot_vacancy(
            slot.slot(),
            Arc::new(move || {
                wakes.fetch_add(1, Ordering::SeqCst);
            })
        ),
        SlotVacancyEnrollment::Vacant
    ));
    assert_eq!(wake_count.load(Ordering::SeqCst), 0);
}

/// Refusing a word with no host owner is a different invariant failure
/// from refusing a second live host admission. Preserve that distinction
/// through RuntimeError::Configuration so a signed receipt identifies it.
#[test]
fn unowned_occupancy_refusal_identifies_the_word_and_requested_mm() {
    let table = Box::leak(Box::new(Occupancy::new()));
    let slot = HostExecutionSlot::allocate().unwrap();
    let vcpu = Vcpu::new(42_311);
    table.install(slot.slot(), key(mm(42_312))).unwrap();
    let error = MmOccupancy::install_in(
        table,
        slot.slot(),
        mm(42_313),
        &fence(),
        PauseEndpoint::Registered {
            registry: vcpu.registry.clone(),
            tid: vcpu.tid,
        },
    )
    .err()
    .expect("refuse an unowned occupancy word");
    assert_eq!(table.running_raw(slot.slot()), 42_312);
    assert!(PORTS[slot.slot().index()].lock().running.is_none());
    assert!(
        error.to_string().contains("without a host owner"),
        "{error}"
    );
    assert!(error.to_string().contains("42313"), "{error}");
    table.vacate_any(slot.slot());
}

fn fence() -> MmFence {
    Arc::new(carrick_thread::fork_quiesce::PtQuiesce::new())
}

#[derive(Clone)]
struct CountKick(Arc<AtomicUsize>);
impl carrick_hal::VcpuKick for CountKick {
    fn kick(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// A registered vCPU: its registry, flag and kick counter.
struct Vcpu {
    registry: Arc<carrick_hal::GenericVcpuRegistry>,
    tid: ThreadId,
    flag: Arc<InGuestFlag>,
    kicks: Arc<AtomicUsize>,
}

impl Vcpu {
    fn new(tid: i32) -> Self {
        let registry = Arc::new(carrick_hal::GenericVcpuRegistry::new());
        let tid = ThreadId::synthetic_for_tests(tid);
        let flag = Arc::new(InGuestFlag::for_guest_thread());
        let kicks = Arc::new(AtomicUsize::new(0));
        assert!(matches!(
            registry.subscribe_register(
                tid,
                Box::new(CountKick(kicks.clone())),
                &flag,
                Arc::new(|| {})
            ),
            VcpuRegistrationEnrollment::Registered
        ));
        Self {
            registry,
            tid,
            flag,
            kicks,
        }
    }

    fn occupy(
        &self,
        slot: &HostExecutionSlot,
        mm: MmId,
        fence: &MmFence,
    ) -> Result<MmOccupancy, MmOccupancyError> {
        MmOccupancy::install_registered_for_test(
            slot.slot(),
            mm,
            fence,
            self.registry.clone(),
            self.tid,
        )
    }
}

impl Drop for Vcpu {
    fn drop(&mut self) {
        self.registry.unregister(self.tid);
    }
}

/// Green of the red-first `kernel.mm.address-space-occupancy` case (the red
/// ran against the exact-MM census at 3c52608b8): a vCPU whose executor
/// loaded a thread of Y but which now runs Z is drained by a pause of Z and
/// not waited for by a pause of Y.
#[test]
fn a_pause_of_z_drains_a_vcpu_switched_from_y_to_z() {
    let (y, z) = (mm(41_001), mm(41_002));
    let (fence_y, fence_z) = (fence(), fence());
    let slot = HostExecutionSlot::allocate().unwrap();
    let vcpu = Vcpu::new(41_010);
    let mut occupancy = vcpu.occupy(&slot, y, &fence_y).unwrap();
    occupancy.switch_for_test(z, &fence_z);
    vcpu.flag.enter_guest();

    assert!(residents(y, &fence_y, None).is_empty());
    let tid = ThreadId::synthetic_for_tests(41_011);
    let refused = crate::dispatch::mm_quiesce::try_acquire_pt_pause_for_test(
        &fence_z,
        z,
        tid,
        crate::dispatch::mm_quiesce::PtPauseBudget::DEFAULT,
    );
    assert!(
        matches!(
            refused,
            Err(crate::dispatch::mm_quiesce::PtPauseTryError::SiblingInGuest)
        ),
        "a pause of Z must not be granted while a vCPU running Z is in guest"
    );
    assert_eq!(vcpu.kicks.load(Ordering::SeqCst), 1, "the pause kicks it");
    vcpu.flag.leave_guest();
    let Ok(granted) = crate::dispatch::mm_quiesce::try_acquire_pt_pause_for_test(
        &fence_z,
        z,
        tid,
        crate::dispatch::mm_quiesce::PtPauseBudget::DEFAULT,
    ) else {
        panic!("granted once the vCPU left the guest");
    };
    assert_eq!(granted.drained_count(), 1);
    drop(granted);
    drop(occupancy);
    assert!(residents(z, &fence_z, None).is_empty());
}

/// Two processes share an MM (the vfork shape): the population of the MM is
/// every vCPU running it, whichever process's thread its executor loaded.
#[test]
fn every_vcpu_running_an_mm_is_counted_whatever_process_it_loaded() {
    let (_parent_kernel, _parent) = bootstrap_thread(41_100);
    let (_child_kernel, _child) = bootstrap_thread(41_200);
    let shared = mm(41_101);
    let shared_fence = fence();
    let (a, b) = (
        HostExecutionSlot::allocate().unwrap(),
        HostExecutionSlot::allocate().unwrap(),
    );
    let (parent_vcpu, child_vcpu) = (Vcpu::new(41_110), Vcpu::new(41_210));
    let _parent = MmOccupancy::install_registered_for_test(
        a.slot(),
        shared,
        &shared_fence,
        parent_vcpu.registry.clone(),
        parent_vcpu.tid,
    )
    .unwrap();
    let _child = MmOccupancy::install_registered_for_test(
        b.slot(),
        shared,
        &shared_fence,
        child_vcpu.registry.clone(),
        child_vcpu.tid,
    )
    .unwrap();
    let everyone = residents(shared, &shared_fence, None);
    let mut tids = everyone.tids();
    tids.sort_by_key(|tid| tid.raw());
    assert_eq!(tids, [parent_vcpu.tid, child_vcpu.tid]);
    assert_eq!(
        residents(shared, &shared_fence, Some(a.slot())).tids(),
        [child_vcpu.tid]
    );
    assert_eq!(kick_running(shared, &shared_fence, Some(a.slot())), 1);
    assert_eq!(parent_vcpu.kicks.load(Ordering::SeqCst), 0);
    assert_eq!(child_vcpu.kicks.load(Ordering::SeqCst), 1);
    // The same MM id under another kernel graph's fence is another MM.
    assert!(residents(shared, &fence(), None).is_empty());
    assert!(is_running_anywhere(shared, &shared_fence));
}

/// `kernel.mm.executor-admission`: a rejected install on an occupied slot
/// leaves the running occupant and its exact endpoint in place, and a drain
/// kicks only that endpoint.
#[test]
fn rejected_install_preserves_live_pause_endpoint() {
    use carrick_conformance_contract::{
        Completeness, ContractId, ContractObservation, ContractRegistry, ExecutionLayer,
        SemanticAssertion, WorkMetric, WorkSnapshot, evaluate,
    };
    use sha2::{Digest, Sha256};
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let registry_contracts = ContractRegistry::load(root).unwrap();
    let mut observations = Vec::new();
    for scale in [1, 8, 32, 128] {
        let (_kernel, _context) = bootstrap_thread(41_300 + scale);
        let space = mm(41_300 + scale as u64);
        let space_fence = fence();
        let slot = HostExecutionSlot::allocate().unwrap();
        let running = Vcpu::new(41_400 + scale);
        let displaced = Vcpu::new(41_500 + scale);
        let original = MmOccupancy::install_registered_for_test(
            slot.slot(),
            space,
            &space_fence,
            running.registry.clone(),
            running.tid,
        )
        .unwrap();
        running.flag.enter_guest();
        let mut original_visible = true;
        for _ in 0..scale {
            assert!(matches!(
                MmOccupancy::install_registered_for_test(
                    slot.slot(),
                    mm(41_999),
                    &fence(),
                    displaced.registry.clone(),
                    displaced.tid,
                ),
                Err(MmOccupancyError::SlotBusy { .. })
            ));
            let held = residents(space, &space_fence, None);
            assert_eq!(held.len(), 1);
            original_visible &=
                held.any_in_guest() && held.first_in_guest_tid() == Some(running.tid);
            held.kick_all_in_guest();
        }
        let original_calls = running.kicks.load(Ordering::SeqCst) as u64;
        let rejected_calls = displaced.kicks.load(Ordering::SeqCst) as u64;
        let mut work = WorkSnapshot::new();
        work.insert(
            WorkMetric::HostBackendCalls,
            original_calls + rejected_calls,
        )
        .unwrap();
        observations.push(ContractObservation {
            contract_id: ContractId::new("kernel.mm.executor-admission").unwrap(),
            layer: ExecutionLayer::VmFree,
            implementation_revision: format!(
                "sha256:{:x}",
                Sha256::digest(include_bytes!("../mm_occupancy.rs"))
            ),
            fixture_identity: "unit:duplicate-admission-live-endpoint".into(),
            scale: scale as u64,
            semantic_assertions: vec![
                SemanticAssertion {
                    name: "rejected_duplicate_preserves_running_owner".into(),
                    passed: original_visible,
                    detail: None,
                },
                SemanticAssertion {
                    name: "drain_kicks_only_original_owner".into(),
                    passed: original_calls == scale as u64 && rejected_calls == 0,
                    detail: Some(format!(
                        "original={original_calls}, rejected={rejected_calls}"
                    )),
                },
            ],
            work: Some(work),
            timing: None,
            completeness: Completeness::Complete,
        });
        running.flag.leave_guest();
        assert!(!residents(space, &space_fence, None).any_in_guest());
        drop(original);
        assert_eq!(occupant_count_for_probe(space, &space_fence), 0);
    }
    evaluate(
        registry_contracts
            .require("kernel.mm.executor-admission")
            .unwrap(),
        &observations,
    )
    .unwrap();
}

/// A drain started while a rejected installer contends for the slot still
/// waits for the original occupant before granting mutation.
#[test]
fn rejected_install_still_drains_original_before_granting_mutation() {
    #[derive(Clone)]
    struct ParkOriginal {
        flag: Arc<InGuestFlag>,
        calls: Arc<AtomicUsize>,
    }
    impl carrick_hal::VcpuKick for ParkOriginal {
        fn kick(&self) {
            self.calls.fetch_add(1, Ordering::SeqCst);
            // Deterministic safe point: the kick is what makes it leave.
            self.flag.leave_guest();
        }
    }
    let space = mm(41_600);
    let space_fence = fence();
    let slot = HostExecutionSlot::allocate().unwrap();
    let registry = Arc::new(carrick_hal::GenericVcpuRegistry::new());
    let flag = Arc::new(InGuestFlag::for_guest_thread());
    let calls = Arc::new(AtomicUsize::new(0));
    let tid = ThreadId::synthetic_for_tests(41_601);
    assert!(matches!(
        registry.subscribe_register(
            tid,
            Box::new(ParkOriginal {
                flag: flag.clone(),
                calls: calls.clone()
            }),
            &flag,
            Arc::new(|| {})
        ),
        VcpuRegistrationEnrollment::Registered
    ));
    let original = MmOccupancy::install_registered_for_test(
        slot.slot(),
        space,
        &space_fence,
        registry.clone(),
        tid,
    )
    .unwrap();
    flag.enter_guest();
    let wrong = Arc::new(carrick_hal::GenericVcpuRegistry::new());
    assert!(matches!(
        MmOccupancy::install_registered_for_test(slot.slot(), space, &space_fence, wrong, tid),
        Err(MmOccupancyError::SlotBusy { .. })
    ));
    let pause = crate::dispatch::mm_quiesce::acquire_pt_pause(
        &space_fence,
        space,
        ThreadId::synthetic_for_tests(41_602),
        crate::dispatch::mm_quiesce::PtPauseBudget::DEFAULT,
    )
    .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(
        !flag.is_in_guest(),
        "mutation cannot overlap original execution"
    );
    assert!(space_fence.is_quiescing());
    drop(pause);
    assert!(!space_fence.is_quiescing());
    drop(original);
    registry.unregister(tid);
}

#[test]
fn failed_crash_participation_vacates_the_slot() {
    let dispatcher = crate::dispatch::SyscallDispatcher::new();
    let context = dispatcher.capture_one_task_context().expect("task context");
    let thread = context.thread().clone();
    let _outside = thread
        .enter_crash_safe_point_participation()
        .expect("outside participation");
    let slot = HostExecutionSlot::allocate().unwrap();
    let vcpu = Vcpu::new(41_701);
    assert!(matches!(
        dispatcher.enter_mm_executor_for_thread(
            Some(thread.clone()),
            vcpu.registry.clone(),
            vcpu.tid,
            slot.slot(),
        ),
        Err(MmOccupancyError::CrashParticipationAlreadyActive { thread: rejected })
            if rejected == thread.key()
    ));
    assert_eq!(dispatcher.mm_occupancy_probe()(), 0);
    assert!(
        dispatcher
            .enter_mm_executor_for_thread(None, vcpu.registry.clone(), vcpu.tid, slot.slot())
            .is_ok(),
        "the refused admission left the slot vacant"
    );
}

/// An admitted thread whose task leaves its vCPU (an executor preempted it
/// at a syscall boundary) vacates the slot but stays admitted, so another
/// task can be loaded on that vCPU; it re-occupies whichever vCPU loads it.
#[test]
fn an_unloaded_admission_vacates_its_slot_and_reoccupies_where_it_is_loaded() {
    let dispatcher = crate::dispatch::SyscallDispatcher::new();
    let context = dispatcher.capture_one_task_context().expect("task context");
    let (first, second) = (
        HostExecutionSlot::allocate().unwrap(),
        HostExecutionSlot::allocate().unwrap(),
    );
    let vcpu = Vcpu::new(41_750);
    let mut admitted = dispatcher
        .enter_mm_executor_for_thread(
            Some(context.thread().clone()),
            vcpu.registry.clone(),
            vcpu.tid,
            first.slot(),
        )
        .expect("admitted on the first vCPU");
    assert_eq!(admitted.current_slot(), Some(first.slot()));
    admitted.vacate_slot();
    assert_eq!(admitted.current_slot(), None);
    assert!(context.thread().is_crash_safe_point_participant());
    let other = Vcpu::new(41_751);
    let next = dispatcher
        .enter_mm_executor_for_thread(None, other.registry.clone(), other.tid, first.slot())
        .expect("another task loads on the vacated vCPU");
    admitted
        .occupy_slot(second.slot())
        .expect("reloaded elsewhere");
    assert_eq!(admitted.current_slot(), Some(second.slot()));
    assert_eq!(dispatcher.mm_occupancy_probe()(), 2);
    drop(next);
    drop(admitted);
    assert_eq!(dispatcher.mm_occupancy_probe()(), 0);
    assert!(!context.thread().is_crash_safe_point_participant());
}

#[test]
fn vacating_one_occupant_preserves_the_other_and_unwind_vacates() {
    let space = mm(41_800);
    let space_fence = fence();
    let (a, b) = (
        HostExecutionSlot::allocate().unwrap(),
        HostExecutionSlot::allocate().unwrap(),
    );
    let (va, vb) = (Vcpu::new(41_801), Vcpu::new(41_802));
    let first = va.occupy(&a, space, &space_fence).unwrap();
    let second = vb.occupy(&b, space, &space_fence).unwrap();
    assert_eq!(occupant_count_for_probe(space, &space_fence), 2);
    drop(second);
    assert_eq!(residents(space, &space_fence, None).tids(), [va.tid]);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _doomed = vb.occupy(&b, space, &space_fence).unwrap();
        assert_eq!(occupant_count_for_probe(space, &space_fence), 2);
        panic!("admitted executor quantum unwound");
    }));
    assert!(result.is_err());
    assert_eq!(
        occupant_count_for_probe(space, &space_fence),
        1,
        "an unwound executor must vacate its slot"
    );
    drop(first);
    assert_eq!(occupant_count_for_probe(space, &space_fence), 0);
}

#[test]
fn a_vcpu_without_a_mailbox_keeps_one_host_slot_per_thread() {
    let first = execution_slot_for_current_thread(None).unwrap();
    assert_eq!(execution_slot_for_current_thread(None).unwrap(), first);
    assert!(first.as_zone().is_none());
    assert_eq!(
        execution_slot_for_current_thread(Some(7)).unwrap(),
        ExecutionSlot::zone(ZoneSlotId::new(7))
    );
    let other = std::thread::spawn(|| execution_slot_for_current_thread(None).unwrap())
        .join()
        .unwrap();
    assert_ne!(other, first);
}

/// Private tables for a publication test (the zone's live in the EL1 region).
fn space_tables() -> (&'static AddressSpaces, &'static Occupancy) {
    (
        Box::leak(Box::new(AddressSpaces::new())),
        Box::leak(Box::new(Occupancy::new())),
    )
}

/// Contract `kernel.el1.address-space-switch`: a published address space's
/// gate follows the MM's fence, so guest EL1 cannot install it while a pause
/// of the MM is in force (raised before the pause scans the occupancy
/// table), and a publication made during a pause starts raised.
#[test]
fn a_published_gate_follows_the_mm_fence() {
    let (spaces, occupancy) = space_tables();
    let mm_fence = fence();
    let publication = publish_for_test(spaces, occupancy, mm(42_001), &mm_fence, 0x1000).unwrap();
    let index = spaces.find(42_001).unwrap();
    assert_eq!(spaces.gate(index), 0, "open once published");
    assert!(spaces.grant(index, 42_001).is_some());

    mm_fence.set_quiescing();
    assert_eq!(spaces.gate(index), 1, "raised with the fence");
    assert!(spaces.grant(index, 42_001).is_none());
    mm_fence.end();
    assert_eq!(spaces.gate(index), 0, "lowered when the pause ends");

    // Published while a pause is in force: raised until that pause ends.
    let other_fence = fence();
    other_fence.set_quiescing();
    let other = publish_for_test(spaces, occupancy, mm(42_002), &other_fence, 0x2000).unwrap();
    let other_index = spaces.find(42_002).unwrap();
    assert_eq!(spaces.gate(other_index), 1);
    other_fence.end();
    assert_eq!(spaces.gate(other_index), 0);

    // One publication per MM.
    assert!(publish_for_test(spaces, occupancy, mm(42_001), &mm_fence, 0x1000).is_none());
    drop(other);
    drop(publication);
}

#[test]
fn a_published_fence_waits_for_the_exact_guest_editor() {
    let (spaces, occupancy) = space_tables();
    let mm_fence = fence();
    let publication = publish_for_test(spaces, occupancy, mm(42_051), &mm_fence, 0x1800).unwrap();
    let index = spaces.find(42_051).unwrap();
    let editor = spaces
        .try_begin_edit(
            index,
            42_051,
            carrick_sched_core::EditorHolder::from_worker(6).unwrap(),
        )
        .expect("EL1 owns the open space before the host pause");

    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let host_fence = Arc::clone(&mm_fence);
    let host = std::thread::spawn(move || {
        started_tx.send(()).unwrap();
        host_fence.set_quiescing();
        done_tx.send(()).unwrap();
    });
    started_rx.recv().unwrap();
    for _ in 0..1_000_000 {
        if spaces.gate(index) != 0 {
            break;
        }
        std::thread::yield_now();
    }
    assert_ne!(spaces.gate(index), 0, "host closes the gate first");
    assert!(
        done_rx
            .recv_timeout(std::time::Duration::from_millis(20))
            .is_err(),
        "the host pause must not pass the live guest editor"
    );

    drop(editor);
    done_rx
        .recv_timeout(std::time::Duration::from_secs(1))
        .expect("guest editor release acknowledges the pause");
    host.join().unwrap();
    mm_fence.end();
    drop(publication);
}

/// Retirement: closing the gate refuses every later install, and dropping
/// the publication frees the entry and unbinds the fence, after no vCPU in
/// the guest holds the space.
#[test]
fn a_retired_publication_is_closed_unbound_and_freed() {
    let (spaces, occupancy) = space_tables();
    let mm_fence = fence();
    let publication = publish_for_test(spaces, occupancy, mm(42_101), &mm_fence, 0x3000).unwrap();
    let index = spaces.find(42_101).unwrap();
    publication.close();
    assert!(spaces.grant(index, 42_101).is_none(), "closed for good");
    mm_fence.set_quiescing();
    mm_fence.end();
    assert!(
        spaces.grant(index, 42_101).is_none(),
        "a pause does not reopen it"
    );
    drop(publication);
    assert_eq!(spaces.find(42_101), None, "freed");
    assert!(
        mm_fence.unbind_mirror().is_none(),
        "the fence no longer raises it"
    );
    let again = publish_for_test(spaces, occupancy, mm(42_102), &mm_fence, 0x4000).unwrap();
    assert!(
        spaces.find(42_102).is_some(),
        "the MM's fence can be bound again"
    );
    drop(again);
}

/// Contract `kernel.el1.address-space-switch`: a zone vCPU a pause found
/// running the MM is drained once guest EL1 moved it off the MM, even while
/// it stays in the guest. The executor's port names the thread it loaded,
/// whose in-guest flag stays set across what EL1 runs there; with the MM's
/// gate raised EL1 cannot put the MM back, so the word leaving it is final.
/// (A drain that read only the flag hung the first signed two-process run:
/// the vCPU it waited for was idling in WFI on the maintenance root.)
#[test]
fn a_zone_vcpu_moved_off_the_mm_is_drained_while_it_stays_in_guest() {
    let (_, occupancy) = space_tables();
    let space = mm(42_201);
    let slot = ExecutionSlot::zone(ZoneSlotId::new(3));
    let vcpu = Vcpu::new(42_201);
    assert!(occupancy.replace(slot, 0, space.raw()));
    vcpu.flag.enter_guest();
    let residents = MmResidents {
        members: vec![Resident::zone(
            occupancy,
            slot,
            space,
            PauseEndpoint::Registered {
                registry: vcpu.registry.clone(),
                tid: vcpu.tid,
            },
        )],
    };
    assert!(residents.any_in_guest(), "runs the MM in the guest");

    // EL1 switched to the maintenance root; the vCPU stays in the guest.
    assert!(occupancy.replace(slot, space.raw(), 0));
    assert!(!residents.any_in_guest(), "off the MM: drained");

    // Or EL1 moved it to another address space.
    assert!(occupancy.replace(slot, 0, mm(42_202).raw()));
    assert!(!residents.any_in_guest(), "another space is not the MM's");
    assert_eq!(occupancy.vacate_any(slot), mm(42_202).raw());
    vcpu.flag.leave_guest();
}

/// The process-global guest COW settlement is one slot: tests that install
/// a recorder hold this for as long as they read it (#2947 review).
static GUEST_COW_RECORDER: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

/// Records every settlement: the MM key, and whether its EL1 editor was
/// already gone and the gate raised in `spaces` when it ran.
struct RecordingSettlement {
    spaces: &'static AddressSpaces,
    runs: parking_lot::Mutex<Vec<(u64, bool)>>,
}

impl carrick_el1_abi::CowGrantSettlement for RecordingSettlement {
    fn settle(&self, excluded: &carrick_sched_core::ExcludedEditor<'_>) {
        let key = excluded.key();
        let exclusive = self.spaces.find(key).is_some_and(|index| {
            self.spaces.active_editor(index).is_none() && self.spaces.gate(index) != 0
        });
        self.runs.lock().push((key, exclusive));
    }
    fn release(&self, _excluded: &carrick_sched_core::ExcludedEditor<'_>) {}
}

use carrick_core_abi::carrier_capabilities::CowSupply;

fn guest_grant_record(
    cow_supply: CowSupply,
) -> carrick_core_abi::carrier_capabilities::CarrierCapabilities {
    use carrick_core_abi::carrier_capabilities::{
        CarrierCapabilities, CarrierCapabilitiesInit, CpuCount, ExecVenue, JobControl,
        PrivateFileVenue, ProcessFork, SignalDelivery, ThreadExecutors, TimerDelivery, VcpuBudget,
    };
    unsafe {
        CarrierCapabilities::from_parts_unchecked(CarrierCapabilitiesInit {
            executors: ThreadExecutors::Siblings,
            cpu_count: CpuCount::new(std::num::NonZeroU8::MIN),
            vcpu_budget: VcpuBudget::new(std::num::NonZeroU32::MIN),
            counter_frequency: carrick_guest_arch::CounterFrequency::new(std::num::NonZeroU64::MIN),
            process_fork: ProcessFork::Native,
            exec_venue: ExecVenue::NativeSuccessor,
            signal_delivery: SignalDelivery::Full,
            timer_delivery: TimerDelivery::Full,
            job_control: JobControl::Served,
            cow_supply,
            private_file_venue: PrivateFileVenue::HostEager,
            host_thread_birth: carrick_guest_arch::carrier_capabilities::HostThreadBirth::Refused,
        })
    }
}

/// Row 7 decides the global fallback: a `HostOnly` (or unstamped) carrier
/// record never installs the pool's guest COW settlement, so a host
/// exclusion runs none, even when the carrier offers one.
#[test]
fn a_host_only_record_never_installs_the_guest_cow_settlement() {
    let _serial = GUEST_COW_RECORDER.lock();
    let (spaces, occupancy) = space_tables();
    let recorder = Arc::new(RecordingSettlement {
        spaces,
        runs: parking_lot::Mutex::new(Vec::new()),
    });
    assert!(!install_guest_cow_settlement(
        Some(guest_grant_record(CowSupply::HostOnly)),
        recorder.clone()
    ));
    assert!(!install_guest_cow_settlement(None, recorder.clone()));
    let mm_fence = fence();
    let publication = publish_for_test(spaces, occupancy, mm(42_309), &mm_fence, 0x3900).unwrap();
    let exclusion = exclude_el1_editor_in(
        SpaceTables {
            spaces,
            occupancy,
            zone: None,
            backing: None,
        },
        mm(42_309),
    )
    .expect("published");
    assert!(
        recorder.runs.lock().iter().all(|(key, _)| *key != 42_309),
        "a HostOnly carrier ran the guest COW settlement"
    );
    drop(exclusion);
    drop(publication);
    mm_fence.end();
}

/// Guest EL1 COW completions must be settled before the host touches an
/// MM, and only while no EL1 editor can add one: both host exclusions of an
/// MM's editor (its page-table pause and a mutation guard) run the
/// settlement after the admitted editor left and with the gate raised.
#[test]
fn every_host_exclusion_settles_guest_cow_after_the_editor_leaves() {
    let _serial = GUEST_COW_RECORDER.lock();
    let (spaces, occupancy) = space_tables();
    let recorder = Arc::new(RecordingSettlement {
        spaces,
        runs: parking_lot::Mutex::new(Vec::new()),
    });
    assert!(install_guest_cow_settlement(
        Some(guest_grant_record(CowSupply::GuestGrant)),
        recorder.clone()
    ));
    // Other tests pause their own MMs through private tables too.
    let ours = || -> Vec<(u64, bool)> {
        recorder
            .runs
            .lock()
            .iter()
            .copied()
            .filter(|(key, _)| *key == 42_301)
            .collect()
    };
    let mm_fence = fence();
    let publication = publish_for_test(spaces, occupancy, mm(42_301), &mm_fence, 0x3800).unwrap();
    let index = spaces.find(42_301).unwrap();
    let editor = spaces
        .try_begin_edit(
            index,
            42_301,
            carrick_sched_core::EditorHolder::from_worker(8).unwrap(),
        )
        .expect("EL1 edits the open space");
    let host_fence = Arc::clone(&mm_fence);
    let host = std::thread::spawn(move || host_fence.set_quiescing());
    for _ in 0..1_000_000 {
        if spaces.gate(index) != 0 {
            break;
        }
        std::thread::yield_now();
    }
    assert!(
        ours().is_empty(),
        "no settlement while EL1 may still complete a COW"
    );
    drop(editor);
    host.join().unwrap();
    assert_eq!(ours(), vec![(42_301, true)]);
    mm_fence.end();

    let exclusion = exclude_el1_editor_in(
        SpaceTables {
            spaces,
            occupancy,
            zone: None,
            backing: None,
        },
        mm(42_301),
    )
    .expect("published");
    assert_eq!(ours(), vec![(42_301, true), (42_301, true)]);
    drop(exclusion);
    drop(publication);
}

/// #2947: a fork whose parent has an unsettled guest COW completion is
/// retained as carrier work, and the answer to that work settles the MM
/// itself. With no completion it excludes nothing. With one, and the MM's
/// EL1 editor held on another vCPU, the answer must not wait for that
/// editor (the carrier would spin in its acknowledgement for as long as the
/// sibling holds it): it leaves the completion unsettled, lowers the gate it
/// raised, and answers at once, so the fork parks on the editor's release.
/// After the release, the next answer settles under its own exclusion.
#[test]
fn carrier_work_answer_leaves_a_held_editor_to_the_forks_wait() {
    static POOL: carrick_el1_abi::CowGrantPool = carrick_el1_abi::CowGrantPool::new();
    const KEY: u64 = 42_311;
    let _serial = GUEST_COW_RECORDER.lock();
    let (spaces, occupancy) = space_tables();
    let recorder = Arc::new(RecordingSettlement {
        spaces,
        runs: parking_lot::Mutex::new(Vec::new()),
    });
    assert!(install_guest_cow_settlement(
        Some(guest_grant_record(CowSupply::GuestGrant)),
        recorder.clone()
    ));
    let ours = || -> Vec<(u64, bool)> {
        recorder
            .runs
            .lock()
            .iter()
            .copied()
            .filter(|(key, _)| *key == KEY)
            .collect()
    };
    let tables = move || SpaceTables {
        spaces,
        occupancy,
        zone: None,
        backing: None,
    };
    let mm_fence = fence();
    let publication = publish_for_test(spaces, occupancy, mm(KEY), &mm_fence, 0x3c00).unwrap();

    assert_eq!(
        settle_unsettled_guest_cow_in(tables(), Some(&POOL), mm(KEY)),
        GuestCowSettlement::Nothing
    );
    assert!(ours().is_empty(), "nothing unsettled: no exclusion");

    let nz = |v| std::num::NonZeroU64::new(v).unwrap();
    POOL.publish(
        KEY,
        0x8_0000_4000,
        carrick_mmu_core::aarch64::descriptor_txn::BackingIdentity {
            frame_id: nz(10),
            mapping_id: nz(11),
            owner_generation: nz(12),
            inventory_revision: nz(13),
        },
    )
    .unwrap();
    let grant = POOL.claim(KEY, 0).unwrap();
    assert!(POOL.complete(&carrick_core_abi::CowGrantCompletion {
        purpose: carrick_core_abi::CowGrantPurpose::UserWrite,
        grant,
        span_va: 0x4000_1000,
        span_len: 0x3000,
        old_ipa: 0x9_0000_1000,
        new_ipa: grant.physical_ipa + 0x1000,
        tables_linked: 0,
    }));
    assert!(POOL.has_completions_for(KEY));

    let index = spaces.find(KEY).unwrap();
    let editor = spaces
        .try_begin_edit(
            index,
            KEY,
            carrick_sched_core::EditorHolder::from_worker(8).unwrap(),
        )
        .expect("a sibling's EL1 edit holds the editor");
    let answer =
        std::thread::spawn(move || settle_unsettled_guest_cow_in(tables(), Some(&POOL), mm(KEY)));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !answer.is_finished() && std::time::Instant::now() < deadline {
        std::thread::yield_now();
    }
    let answered = answer.is_finished();
    // Let a waiting answer finish before asserting, so a failure joins it.
    drop(editor);
    let held = answer.join().unwrap();
    assert!(
        answered,
        "the carrier-work answer waited for the sibling's EL1 editor"
    );
    assert!(
        ours().is_empty(),
        "no settlement while the sibling's editor may still complete a COW"
    );
    assert!(POOL.has_completions_for(KEY), "the completion stays owed");
    assert_eq!(
        spaces.gate(index),
        0,
        "the answer lowered the gate it raised"
    );
    assert_eq!(held, GuestCowSettlement::EditorHeld);

    assert_eq!(
        settle_unsettled_guest_cow_in(tables(), Some(&POOL), mm(KEY)),
        GuestCowSettlement::Settled
    );
    assert_eq!(
        ours(),
        vec![(KEY, true)],
        "after the release, the answer settled the requester's MM under its own exclusion"
    );
    drop(publication);
}

#[test]
fn pre_admission_owner_blocks_publication_and_refuses_without_relocking() {
    let (spaces, occupancy) = space_tables();
    let tables = SpaceTables {
        spaces,
        occupancy,
        zone: None,
        backing: None,
    };
    let key = mm(42_901);
    let guard = PreAdmissionGuard::acquire_in(tables, key).unwrap();
    let permit = guard.permit().unwrap();
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (published_tx, published_rx) = std::sync::mpsc::channel();
    let successor = std::thread::spawn(move || {
        started_tx.send(()).unwrap();
        let published = publish_for_test(spaces, occupancy, key, &fence(), 0x9000).unwrap();
        published_tx.send(()).unwrap();
        published
    });
    started_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    assert!(
        published_rx
            .recv_timeout(std::time::Duration::from_millis(100))
            .is_err()
    );
    assert!(permit.unpublished());
    let mm_fence = fence();
    // This is the same stage-1 mutation pause acquired BEFORE publication by
    // BoundAddressSpaceAdmission. A guest edit arriving between publication
    // and root import sees the already-raised gate.
    mm_fence.set_quiescing();
    let publication = guard
        .publish(
            &mm_fence,
            0x1000,
            0x1000,
            0,
            0,
            ReservationRootPublication {
                limits: ReservationLimits {
                    address: u64::MAX,
                    data: u64::MAX,
                },
                provider: None,
            },
        )
        .unwrap();
    let index = spaces.find(key.raw()).unwrap();
    let editing = std::thread::spawn(move || {
        spaces
            .try_begin_edit(
                index,
                key.raw(),
                carrick_sched_core::EditorHolder::from_worker(0).unwrap(),
            )
            .is_some()
    });
    assert!(
        !editing.join().unwrap(),
        "concurrent edit entered publication/admission gap"
    );
    assert!(!permit.unpublished());
    guard.refuse(publication);
    assert!(permit.unpublished());
    assert!(spaces.find(key.raw()).is_none());
    drop(guard);
    mm_fence.end();
    published_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    let successor = successor.join().unwrap();
    let index = spaces.find(key.raw()).unwrap();
    assert_eq!(spaces.grant(index, key.raw()).unwrap().ttbr0, 0x9000);
    drop(successor);
}

#[test]
fn initial_closed_publication_releases_legacy_facts_before_owner_guard() {
    let (spaces, occupancy) = space_tables();
    let key = mm(42_902);
    let pre = PreAdmissionGuard::acquire_in(
        SpaceTables {
            spaces,
            occupancy,
            zone: None,
            backing: None,
        },
        key,
    )
    .unwrap();
    let publication = pre
        .publish_closed(
            &fence(),
            0x10_000,
            0x10_000,
            0,
            0,
            ReservationRootPublication {
                limits: ReservationLimits {
                    address: u64::MAX,
                    data: u64::MAX,
                },
                provider: None,
            },
        )
        .unwrap();
    drop(pre);
    let closed = UnpublishedInitialAddressSpace::from_closed(publication);
    let carrier = std::num::NonZeroU64::new(3).unwrap();
    let token = closed.bind_token(carrier).unwrap();
    assert_eq!(token.mm().raw(), key.raw());
    assert_eq!(token.ttbr0(), 0x10_000);
    assert!(!spaces.is_open(key.raw()));

    let mirror = Arc::new(carrick_guest_mem::protections::MemoryProtections::default());
    let weak = Arc::downgrade(&mirror);
    let authority = carrick_guest_mem::UserMemoryAuthority::from_legacy(mirror);
    // The real dispatcher clears root facts by borrowing this legacy mirror.
    // A guard acquired before that release would self-deadlock here.
    let legacy = authority.legacy().unwrap();
    legacy.set_unmapped(0x4000, 0x1000, false);
    drop(legacy);
    let mut selection = authority.begin_selection().unwrap();
    // SAFETY: this fixture stands for the exact EL1 BIND receipt for this
    // still-closed MM root.
    let handle = unsafe {
        carrick_el1_abi::El1MmHandle::from_admitted_owner(
            carrier,
            carrick_el1_abi::ReservationMm::new(key.raw()).unwrap(),
            std::num::NonZeroU64::new(1).unwrap(),
        )
    };
    assert!(matches!(
        selection.select_owner(handle, || Ok::<_, ()>(
            carrick_guest_mem::OwnerMemorySelection::Immediate
        )),
        Ok(carrick_guest_mem::OwnerMemorySelection::Immediate)
    ));
    let opened = closed.open_admitted(&selection).ok().unwrap();
    drop(selection);
    assert!(spaces.is_open(key.raw()));
    assert_eq!(authority.owner(), Some(handle));
    assert!(weak.upgrade().is_none());
    assert!(
        spaces
            .find(key.raw())
            .is_some_and(|index| spaces.closed_root_identity(index, key.raw()).is_none())
    );
    drop(opened);
}

#[test]
fn owner_fork_publication_keeps_child_unswitchable_until_completion() {
    let (spaces, occupancy) = space_tables();
    let tables = SpaceTables {
        spaces,
        occupancy,
        zone: None,
        backing: None,
    };
    let child = mm(42_990);
    let guard = PreAdmissionGuard::acquire_in(tables, child).unwrap();
    let publication = publish_in_held(
        &guard,
        &fence(),
        0x1000,
        0x1000,
        Anchors {
            brk_current: 0,
            mmap_next: 0,
            limits: ReservationLimits {
                address: u64::MAX,
                data: u64::MAX,
            },
            reservation_provider: None,
        },
        PublicationAdmission::OwnerForkClosed,
    )
    .unwrap();
    let index = spaces.find(child.raw()).unwrap();
    assert_eq!(spaces.gate(index), carrick_sched_core::GATE_CLOSED);
    assert!(spaces.grant(index, child.raw()).is_none());
    assert!(
        spaces
            .try_begin_edit(
                index,
                child.raw(),
                carrick_sched_core::EditorHolder::from_worker(0).unwrap(),
            )
            .is_none()
    );
    let editor = spaces
        .try_begin_closed_child_edit(
            index,
            child.raw(),
            carrick_sched_core::EditorHolder::FIXTURE,
        )
        .unwrap();
    drop(editor);
    assert_eq!(spaces.gate(index), carrick_sched_core::GATE_CLOSED);
    drop(guard);
    drop(publication);
    assert!(spaces.find(child.raw()).is_none());
}

struct RetainedPublicationFixture {
    bytes: carrick_test_support::ZeroedBox<carrick_test_support::TestEl1Region>,
    carrier: std::num::NonZeroU64,
    released: Arc<parking_lot::Mutex<Vec<u64>>>,
}
// SAFETY: this owner retains one aligned, initialized ABI allocation.
unsafe impl AddressSpaceBacking for RetainedPublicationFixture {
    fn region(&self) -> Option<AddressSpaceRegion<'_>> {
        // SAFETY: aligned, zero-initialized ABI fixture; this owner retains it.
        Some(unsafe {
            AddressSpaceRegion {
                carrier: self.carrier,
                zone: &*self
                    .bytes
                    .as_ptr()
                    .add(carrick_el1_abi::EL1_ZONE_OFFSET as usize)
                    .cast::<carrick_el1_abi::ZoneTables>(),
                reservations: &*self
                    .bytes
                    .as_ptr()
                    .add(carrick_el1_abi::EL1_RESERVATIONS_OFFSET as usize)
                    .cast::<carrick_el1::memory::reservations::SharedReservations>(),
            }
        })
    }
    fn settlement(&self) -> Option<Arc<dyn carrick_el1_abi::CowGrantSettlement>> {
        Some(Arc::new(RecordRetainedSettlement(self.released.clone())))
    }
}
struct RecordRetainedSettlement(Arc<parking_lot::Mutex<Vec<u64>>>);
impl carrick_el1_abi::CowGrantSettlement for RecordRetainedSettlement {
    fn settle(&self, _: &carrick_sched_core::ExcludedEditor<'_>) {}
    fn release(&self, excluded: &carrick_sched_core::ExcludedEditor<'_>) {
        self.0.lock().push(excluded.key());
    }
}

#[test]
fn retained_successor_publications_are_closed_and_rollback_in_their_own_carrier() {
    let first = Arc::new(RetainedPublicationFixture {
        bytes: carrick_test_support::TestEl1Region::zeroed(),
        carrier: std::num::NonZeroU64::new(91).unwrap(),
        released: Arc::default(),
    });
    let second = Arc::new(RetainedPublicationFixture {
        bytes: carrick_test_support::TestEl1Region::zeroed(),
        carrier: std::num::NonZeroU64::new(92).unwrap(),
        released: Arc::default(),
    });
    let prepare = |backing: Arc<dyn AddressSpaceBacking>| {
        publish_closed_address_space_in(
            backing,
            mm(42_999),
            &fence(),
            0x20_000,
            0x20_000,
            0,
            0,
            ReservationRootPublication {
                limits: ReservationLimits {
                    address: u64::MAX,
                    data: u64::MAX,
                },
                provider: None,
            },
        )
        .unwrap()
    };
    let a = prepare(first.clone());
    let b = prepare(second.clone());
    for backing in [&first, &second] {
        let region = backing.region().unwrap();
        let index = region.zone.spaces.find(42_999).unwrap();
        assert!(!region.zone.spaces.is_open(42_999));
        assert!(region.zone.spaces.grant(index, 42_999).is_none());
        assert!(
            region
                .zone
                .spaces
                .closed_root_identity(index, 42_999)
                .is_none()
        );
    }
    let released_second = second.released.clone();
    drop(a);
    assert_eq!(*first.released.lock(), vec![42_999]);
    assert!(released_second.lock().is_empty());
    assert!(first.region().unwrap().zone.spaces.find(42_999).is_none());
    assert!(second.region().unwrap().zone.spaces.find(42_999).is_some());
    let weak = Arc::downgrade(&second);
    drop(second);
    assert!(
        weak.upgrade().is_some(),
        "unpublished successor retains its carrier"
    );
    drop(b);
    assert_eq!(*released_second.lock(), vec![42_999]);
    assert!(weak.upgrade().is_none());
}

#[test]
fn refused_retained_publication_releases_every_backing_reference() {
    let backing = Arc::new(RetainedPublicationFixture {
        bytes: carrick_test_support::TestEl1Region::zeroed(),
        carrier: std::num::NonZeroU64::new(93).unwrap(),
        released: Arc::default(),
    });
    let weak = Arc::downgrade(&backing);
    let guard =
        PreAdmissionGuard::acquire_in(SpaceTables::retained(backing.clone()).unwrap(), mm(43_000))
            .unwrap();
    let publication = guard
        .publish_closed(
            &fence(),
            0x20_000,
            0x20_000,
            0,
            0,
            ReservationRootPublication {
                limits: ReservationLimits {
                    address: u64::MAX,
                    data: u64::MAX,
                },
                provider: None,
            },
        )
        .unwrap();
    guard.refuse(publication);
    assert!(backing.region().unwrap().zone.spaces.find(43_000).is_none());
    drop(guard);
    drop(backing);
    assert!(
        weak.upgrade().is_none(),
        "refusal must release the retained carrier"
    );
}

/// #1480 P0-2, host venue: a retired host-served root's owed returns stay
/// owed under its retired key until the host venue released the MM's
/// frames. A failed release mints no receipt and frees nothing; the retry
/// frees exactly them, once.
#[test]
fn host_root_returns_stay_owed_until_its_frames_are_released() {
    use carrick_el1::memory::reservations::{Decision, Placement};
    use carrick_el1_abi::{
        Refusal, ReservationBackingReceipt, ReservationCompletion, ReservationMm,
        ReservationProtection, ReservationRange, ReservationRequest,
    };
    // SAFETY: VM-free: models a completed descriptor and backing commit.
    let completed = |request: ReservationRequest| unsafe {
        ReservationCompletion::after_descriptor_and_backing_commit(
            request,
            ReservationBackingReceipt {
                receipt: request.sequence.raw(),
                granted_bytes: 0,
                returned_bytes: 0,
            },
        )
        .unwrap()
    };
    let backing = Arc::new(RetainedPublicationFixture {
        bytes: carrick_test_support::TestEl1Region::zeroed(),
        carrier: std::num::NonZeroU64::new(96).unwrap(),
        released: Arc::default(),
    });
    let guard =
        PreAdmissionGuard::acquire_in(SpaceTables::retained(backing.clone()).unwrap(), mm(43_004))
            .unwrap();
    let publication = guard
        .publish_closed(
            &fence(),
            0x20_000,
            0x20_000,
            0,
            0,
            ReservationRootPublication {
                limits: ReservationLimits {
                    address: u64::MAX,
                    data: u64::MAX,
                },
                provider: None,
            },
        )
        .unwrap();
    drop(guard);
    let region = backing.region().unwrap();
    let key = ReservationMm::new(43_004).unwrap();
    let index = region.zone.spaces.find(43_004).unwrap().index();
    {
        let mut root = region
            .reservations
            .lock_with_context::<carrick_el1_abi::Aarch64ParkedContext>(index, key)
            .unwrap();
        root.finish_import().unwrap();
        let rw = ReservationProtection::READ_WRITE;
        let request = match root.mmap(Placement::Anywhere, 0x2000, rw) {
            Ok(Decision::Work(request)) => request,
            other => panic!("mapping proposal: {other:?}"),
        };
        let owed: ReservationRange = request.range;
        root.complete(completed(request)).unwrap();
        let Ok(Decision::Work(request)) = root.munmap(owed) else {
            panic!("return proposal");
        };
        let slot = root.reserve_return(request.range).unwrap();
        root.complete_deferring_return(completed(request), slot)
            .unwrap();
    }
    let returns = publication.retired_returns().unwrap();
    // Final retirement closes the space and retires the root owing one.
    drop(publication);
    assert!(region.zone.spaces.find(43_004).is_none());
    assert_eq!(returns.settle(false), Err(Refusal::Busy));
    assert_eq!(returns.settle(true), Ok(1), "the retry frees the slot");
    assert_eq!(returns.settle(true), Ok(0), "and only once");
}

struct RetainedTestProvider(Arc<RetainedPublicationFixture>);
impl crate::dispatch::mem::el1_reservations::HostReservationProvider for RetainedTestProvider {
    fn private_file_venue(&self) -> carrick_guest_mem::PrivateFileVenue {
        carrick_guest_mem::PrivateFileVenue::OwnerGrant
    }
    fn address_space_backing(&self) -> Option<Arc<dyn AddressSpaceBacking>> {
        Some(self.0.clone())
    }
    fn prepare(
        &self,
    ) -> Result<
        Box<dyn crate::dispatch::mem::el1_reservations::PreparedHostReservations>,
        carrick_el1::memory::reservations::Refusal,
    > {
        Err(carrick_el1::memory::reservations::Refusal::MetadataRequired)
    }
}

#[test]
fn retained_host_publication_obeys_switching_policy() {
    // Also run in a fresh process with CARRICK_EL1_MM_SWITCH=0; no env mutation.
    let backing = Arc::new(RetainedPublicationFixture {
        bytes: carrick_test_support::TestEl1Region::zeroed(),
        carrier: std::num::NonZeroU64::new(94).unwrap(),
        released: Arc::default(),
    });
    let provider: Arc<dyn crate::dispatch::mem::el1_reservations::HostReservationProvider> =
        Arc::new(RetainedTestProvider(backing.clone()));
    assert_eq!(
        PreAdmissionGuard::acquire_for_provider(mm(43_001), Some(&provider)).is_some(),
        switching_enabled()
    );
    assert!(backing.region().unwrap().zone.spaces.find(43_001).is_none());
}

#[test]
fn successor_image_import_failure_keeps_old_root_and_success_stays_closed() {
    let backing = Arc::new(RetainedPublicationFixture {
        bytes: carrick_test_support::TestEl1Region::zeroed(),
        carrier: std::num::NonZeroU64::new(95).unwrap(),
        released: Arc::default(),
    });
    let prepare = |id| {
        publish_closed_address_space_in(
            backing.clone(),
            mm(id),
            &fence(),
            0x20_000,
            0x20_000,
            0,
            0,
            ReservationRootPublication {
                limits: ReservationLimits {
                    address: u64::MAX,
                    data: u64::MAX,
                },
                provider: None,
            },
        )
        .unwrap()
    };
    let old = prepare(43_002);
    let next = prepare(43_003);
    let region = backing.region().unwrap();
    let layout = carrick_personality_linux::mm::LinuxReservationLayout {
        heap: carrick_el1_abi::ReservationRange::new(0x1000, 0x100000).unwrap(),
        arena: carrick_el1_abi::ReservationRange::new(0x100000, 0x1000000).unwrap(),
        brk: 0x1000,
        address_limit: u64::MAX,
        data_limit: u64::MAX,
        external_address_bytes: 0,
        external_data_bytes: 0,
    };
    let row = carrick_core::mm::reservation::ImportedMapping {
        range: carrick_el1_abi::ReservationRange::new(0x200000, 0x204000).unwrap(),
        protection: carrick_el1_abi::ReservationProtection::READ_WRITE,
        flags: carrick_el1_abi::ReservationNodeFlags::ANONYMOUS_PRIVATE,
        backing: None,
    };
    let old = old.import_image(layout, [row]).ok().unwrap();
    let old_handle = old.handle();
    let (_, next) = next
        .import_image(layout, [row, row])
        .err()
        .expect("overlapping image must fail");
    assert_eq!(old.handle(), old_handle);
    assert!(region.zone.spaces.find(43_002).is_some());
    let next = next.import_image(layout, [row]).ok().unwrap();
    assert_ne!(old_handle, next.handle());
    assert_eq!(next.handle().carrier(), backing.carrier);
    assert!(!region.zone.spaces.is_open(43_003));
    drop(next);
    assert!(region.zone.spaces.find(43_003).is_none());
    assert!(region.zone.spaces.find(43_002).is_some());
    drop(old);
}

/// Witness 4 (#3633): host `exclude_el1_editor_in` and `SpaceGate::raise`
/// never wait on a set fork-intent marker (they check only the running holder
/// part of `SpaceEntry::active_editor`) and preserve the marker while raised.
#[test]
fn host_exclude_el1_editor_and_gate_raise_ignore_fork_intent_marker() {
    let (spaces, occupancy) = space_tables();
    let mm_fence = fence();
    let target = mm(43_110);
    let publication = publish_for_test(spaces, occupancy, target, &mm_fence, 0x4100).unwrap();
    let index = spaces.find(target.raw()).unwrap();

    let forker_record = carrick_sched_core::RecordId::from_raw(7).unwrap();
    assert!(spaces.plant_fork_intent_for_test(index, target.raw(), forker_record, 11));
    assert!(spaces.has_fork_intent(index));
    assert_eq!(spaces.active_editor(index), None);

    let tables = SpaceTables {
        spaces,
        occupancy,
        zone: None,
        backing: None,
    };

    // Host editor exclusion succeeds immediately without spinning and keeps intent.
    let exclusion = exclude_el1_editor_in(tables.clone(), target)
        .expect("exclude_el1_editor_in must succeed when only fork intent is set");
    assert!(spaces.has_fork_intent(index));
    drop(exclusion);

    // SpaceGate::raise succeeds immediately without spinning and keeps intent.
    let gate = SpaceGate { tables, index };
    carrick_thread::fork_quiesce::FenceMirror::raise(&gate);
    assert!(spaces.has_fork_intent(index));
    carrick_thread::fork_quiesce::FenceMirror::lower(&gate);

    // Clear the planted intent before retirement.
    spaces.clear_fork_intent_for_test(index);
    assert!(spaces.is_editor_word_clear(index));
    drop(publication);
    mm_fence.end();
}
