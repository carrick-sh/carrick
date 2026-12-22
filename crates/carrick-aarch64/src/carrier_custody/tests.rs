//! The carrier VM custody protocol, moved with its tests from
//! `carrick-vmm-hvf/src/trap/carrier_custody.rs` (#3368 S3-P2a cluster 6,
//! rule 16). They drive the neutral ledger and the neutral destroy protocol
//! through a carrier double of [`CarrierVmHandle`] (`cfg(test)` only), so
//! they run in hosted CI.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use super::*;
use carrick_core::mm::retirement::{CarrierLogicalOwner, CarrierStage2RecordSpec};

struct TestBrand;
struct TestSeal(());
const SEAL: TestSeal = TestSeal(());
struct AtomicStatus(std::sync::atomic::AtomicU32);
impl AtomicStatus {
    fn new(value: u32) -> Self {
        Self(std::sync::atomic::AtomicU32::new(value))
    }
    fn set(&self, value: u32) {
        self.0.store(value, std::sync::atomic::Ordering::SeqCst);
    }
    fn get(&self) -> u32 {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}
struct AtomicProof(std::sync::atomic::AtomicBool);
impl AtomicProof {
    fn new(value: bool) -> Self {
        Self(std::sync::atomic::AtomicBool::new(value))
    }
    fn set(&self, value: bool) {
        self.0.store(value, std::sync::atomic::Ordering::SeqCst);
    }
    fn get(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}
impl CarrierCustodyBrand for TestBrand {
    type Seal = TestSeal;
    type Released = Released;
}

type Ledger = CarrierVmLedger<TestBrand>;

/// A carrier double: a ledger, a scripted raw-destroy status, a scripted
/// physical proof and an ordered record of what the protocol asked of it.
struct TestVm {
    ledger: std::sync::Arc<Ledger>,
    destroy_status: AtomicStatus,
    settle_ok: AtomicProof,
    release_ok: AtomicProof,
    destroy_hold: parking_lot::Mutex<Option<std::sync::Arc<std::sync::Barrier>>>,
    settle_hold: parking_lot::Mutex<Option<std::sync::Arc<std::sync::Barrier>>>,
    released_hold: parking_lot::Mutex<Option<std::sync::Arc<std::sync::Barrier>>>,
    events: std::sync::Arc<parking_lot::Mutex<Vec<String>>>,
}

impl TestVm {
    fn new(ledger: std::sync::Arc<Ledger>) -> Self {
        Self {
            ledger,
            destroy_status: AtomicStatus::new(0),
            settle_ok: AtomicProof::new(true),
            release_ok: AtomicProof::new(true),
            destroy_hold: parking_lot::Mutex::new(None),
            settle_hold: parking_lot::Mutex::new(None),
            released_hold: parking_lot::Mutex::new(None),
            events: std::sync::Arc::new(parking_lot::Mutex::new(Vec::new())),
        }
    }

    fn event(&self, event: impl Into<String>) {
        self.events.lock().push(event.into());
    }
}

/// The double's released custody. It holds its ledger weakly: custody
/// parked in the ledger must not keep the ledger alive, or a dropped
/// ledger's parked custody could never be observed.
struct Released(
    std::sync::Weak<Ledger>,
    std::sync::Arc<parking_lot::Mutex<Vec<String>>>,
);
impl Drop for Released {
    fn drop(&mut self) {
        let event = match self.0.upgrade() {
            Some(ledger) => format!("released-dropped:{:?}", ledger.lock(&SEAL).lifecycle()),
            None => "released-dropped:ledger-gone".to_owned(),
        };
        self.1.lock().push(event);
    }
}

impl CarrierVmHandle for TestVm {
    type Brand = TestBrand;

    fn ledger(&self, _seal: &TestSeal) -> &Ledger {
        &self.ledger
    }

    fn destroy_vm(&self, _seal: &TestSeal) -> Stage2Status {
        self.event("destroy_vm");
        let hold = self.destroy_hold.lock().take();
        if let Some(hold) = hold {
            hold.wait();
            hold.wait();
        }
        Stage2Status::from_raw(self.destroy_status.get())
    }

    fn destroy_begun(&self, _seal: &TestSeal) {
        self.event("destroy_begun");
    }

    fn join_physical_callbacks(&self, _seal: &TestSeal) {
        let lifecycle = self.ledger.lock(&SEAL).lifecycle();
        self.event(format!("join:{lifecycle:?}"));
    }

    fn release_destroyed<'id>(
        &self,
        seal: &TestSeal,
        destroying: DestroyingLedger<'id, '_, TestBrand>,
    ) -> Result<(Released, DestroyingTerminalized<'id>), CarrierVmCustodyError> {
        if !self.release_ok.get() {
            self.event("release_refused");
            return Err(CarrierVmCustodyError::LifecycleConflict);
        }
        let guard = destroying.lock(seal)?;
        let terminalized = guard.terminalized();
        drop(guard);
        self.event("release_destroyed");
        Ok((
            Released(
                std::sync::Arc::downgrade(&self.ledger),
                std::sync::Arc::clone(&self.events),
            ),
            terminalized,
        ))
    }

    fn settle_physical_grants(&self, _seal: &TestSeal) -> Result<(), UnsettledPhysicalGrants> {
        self.event("settle");
        let hold = self.settle_hold.lock().take();
        if let Some(hold) = hold {
            hold.wait();
            hold.wait();
        }
        if self.settle_ok.get() {
            Ok(())
        } else {
            Err(UnsettledPhysicalGrants)
        }
    }

    fn vm_released(&self, _seal: &TestSeal) {
        let lifecycle = self.ledger.lock(&SEAL).lifecycle();
        self.event(format!("vm_released:{lifecycle:?}"));
        let hold = self.released_hold.lock().take();
        if let Some(hold) = hold {
            hold.wait();
            hold.wait();
        }
    }
}

fn live_ledger() -> (std::sync::Arc<Ledger>, CarrierVmGeneration) {
    let ledger = std::sync::Arc::new(Ledger::new(&SEAL));
    let generation = ledger.begin_create(&SEAL).expect("begin VM create");
    ledger
        .commit_create(&SEAL, generation, || {})
        .expect("publish VM generation");
    (ledger, generation)
}

fn stage2_spec(
    vm_generation: CarrierVmGeneration,
    owner_generation: u64,
) -> CarrierStage2RecordSpec {
    CarrierStage2RecordSpec {
        vm_generation,
        ipa: 0x4000,
        len: 0x4000,
        host_addr: 0x1234_0000,
        mapped: true,
        backend_map_installed: true,
        release_ipa: true,
        perms: crate::stage2::stage2_perms_bits(carrick_hal::MemPerms::ReadWrite),
        logical_owner: Some(CarrierLogicalOwner {
            id: 7,
            generation: owner_generation,
        }),
    }
}

fn destroy_live(vm: &TestVm) -> Result<(), CarrierVmDestroyError> {
    destroy_vm_with_custody(&SEAL, vm, CarrierVmDestroyTarget::Live)
}

#[derive(Debug)]
struct TestVenue(
    std::sync::Weak<Ledger>,
    std::sync::Arc<parking_lot::Mutex<Vec<RecordPinRelease>>>,
);
impl RecordPinVenue for TestVenue {
    fn release_pin(&self, identity: CarrierStage2RecordIdentity) {
        if let Some(ledger) = self.0.upgrade()
            && let Some(outcome) = ledger.release_stage2_pin(&SEAL, identity)
        {
            self.1.lock().push(outcome);
        }
    }
}

#[test]
fn post_raw_create_failures_never_publish_live_and_terminalize_exact_setup_generation() {
    for stage in ["initial-vcpu", "shared-wait-map", "exec-reconcile"] {
        let ledger = Ledger::new(&SEAL);
        let generation = ledger.begin_create(&SEAL).expect("begin injected create");
        let identity = ledger
            .register_stage2_record(&SEAL, stage2_spec(generation, 70))
            .expect("setup may register exact Creating-generation records");
        assert_eq!(
            ledger.live_generation(),
            None,
            "{stage} published too early"
        );

        ledger
            .abort_created_vm_after_raw_destroy(&SEAL, generation)
            .expect("injected post-create failure rolls back exact raw VM");
        assert_eq!(ledger.live_generation(), None);
        assert!(
            ledger
                .stage2_record_snapshot(identity.record_id)
                .is_some_and(|snapshot| {
                    snapshot.vm_generation == generation && snapshot.terminalized_by_vm_destroy
                })
        );
        assert!(
            ledger.begin_create(&SEAL).is_ok(),
            "{stage} did not restore Vacant"
        );
    }
}

#[test]
fn creating_target_destroy_terminalizes_the_setup_generation_and_keeps_it_on_failure() {
    let ledger = std::sync::Arc::new(Ledger::new(&SEAL));
    let generation = ledger.begin_create(&SEAL).expect("begin create");
    let identity = ledger
        .register_stage2_record(&SEAL, stage2_spec(generation, 72))
        .expect("setup record");
    let vm = TestVm::new(std::sync::Arc::clone(&ledger));
    vm.destroy_status.set(0xfae9_4001);
    assert_eq!(
        destroy_vm_with_custody(&SEAL, &vm, CarrierVmDestroyTarget::Creating(generation)),
        Err(CarrierVmDestroyError::Backend {
            status: Stage2Status::from_raw(0xfae9_4001),
            target: CarrierVmDestroyTarget::Creating(generation),
        })
    );
    assert_eq!(
        ledger.creating_generation(),
        Some(generation),
        "exact Creating custody retained"
    );
    assert!(
        !ledger
            .stage2_record_snapshot(identity.record_id)
            .unwrap()
            .terminalized_by_vm_destroy
    );
    assert_eq!(
        destroy_vm_with_custody(
            &SEAL,
            &vm,
            CarrierVmDestroyTarget::Creating(CarrierVmGeneration(generation.0 + 1))
        ),
        Err(CarrierVmDestroyError::NoExactCreating(CarrierVmGeneration(
            generation.0 + 1
        )))
    );
    vm.destroy_status.set(0);
    destroy_vm_with_custody(&SEAL, &vm, CarrierVmDestroyTarget::Creating(generation))
        .expect("raw destroy of the setup VM");
    assert_eq!(ledger.lock(&SEAL).lifecycle(), CarrierVmLifecycle::Vacant);
    assert!(
        ledger
            .stage2_record_snapshot(identity.record_id)
            .unwrap()
            .terminalized_by_vm_destroy
    );
    assert!(
        !vm.events
            .lock()
            .iter()
            .any(|event| event == "destroy_begun"),
        "a Creating rollback is not a Live destroy"
    );
}

#[test]
fn abort_destroy_preserves_the_exact_live_generation_for_retry() {
    let (ledger, generation) = live_ledger();
    ledger
        .begin_destroy(&SEAL, generation)
        .expect("begin first VM destroy");
    ledger
        .abort_destroy(&SEAL, generation)
        .expect("failed backend destroy restores custody");
    assert_eq!(ledger.live_generation(), Some(generation));
    ledger
        .begin_destroy(&SEAL, generation)
        .expect("same generation remains retryable");
}

#[test]
fn committed_destroy_prevents_a_stale_generation_from_mutating_its_successor() {
    let (ledger, first) = live_ledger();
    let vm = TestVm::new(std::sync::Arc::clone(&ledger));
    ledger
        .begin_destroy(&SEAL, first)
        .expect("begin first destroy");
    assert_eq!(
        ledger.begin_create(&SEAL),
        Err(CarrierVmCustodyError::LifecycleConflict)
    );

    assert_eq!(
        commit_destroy(&SEAL, &vm, CarrierVmGeneration(first.0 + 7)),
        Err(CarrierVmCustodyError::StaleGeneration)
    );
    assert!(
        vm.events.lock().is_empty(),
        "a stale commit must not join, release or prove anything"
    );
    assert_eq!(
        ledger.lock(&SEAL).lifecycle(),
        CarrierVmLifecycle::Destroying(first)
    );
    commit_destroy(&SEAL, &vm, first).expect("terminalize first VM generation");
    let second = ledger
        .begin_create(&SEAL)
        .expect("begin successor VM create");
    assert_ne!(first, second);
    ledger
        .commit_create(&SEAL, second, || {})
        .expect("publish successor VM generation");

    assert_eq!(
        ledger.begin_destroy(&SEAL, first),
        Err(CarrierVmCustodyError::StaleGeneration)
    );
    assert_eq!(
        commit_destroy(&SEAL, &vm, first),
        Err(CarrierVmCustodyError::StaleGeneration)
    );
    assert_eq!(ledger.live_generation(), Some(second));
}

#[test]
fn commit_destroy_joins_releases_and_proves_before_publishing_vacant() {
    let (ledger, generation) = live_ledger();
    let vm = TestVm::new(std::sync::Arc::clone(&ledger));
    ledger
        .begin_destroy(&SEAL, generation)
        .expect("begin destroy");
    commit_destroy(&SEAL, &vm, generation).expect("commit destroy");
    let destroying = format!("{:?}", CarrierVmLifecycle::Destroying(generation));
    assert_eq!(
        *vm.events.lock(),
        vec![
            format!("join:{destroying}"),
            "release_destroyed".to_owned(),
            "settle".to_owned(),
            format!("released-dropped:{destroying}"),
            format!("vm_released:{destroying}"),
        ],
        "callbacks join, custody releases and the proof settles before Vacant"
    );
    assert_eq!(ledger.lock(&SEAL).lifecycle(), CarrierVmLifecycle::Vacant);
}

#[test]
fn unsettled_physical_grants_retain_the_exact_destroying_generation() {
    let (ledger, generation) = live_ledger();
    let identity = ledger
        .register_stage2_record(&SEAL, stage2_spec(generation, 73))
        .expect("record");
    let vm = TestVm::new(std::sync::Arc::clone(&ledger));
    vm.settle_ok.set(false);
    assert_eq!(
        destroy_live(&vm),
        Err(CarrierVmDestroyError::Transition {
            transition: "commit_destroy",
            error: CarrierVmCustodyError::UnsettledPhysicalGrants,
        })
    );
    assert_eq!(
        ledger.lock(&SEAL).lifecycle(),
        CarrierVmLifecycle::Destroying(generation),
        "a failed proof cannot admit a successor"
    );
    assert_eq!(
        ledger.begin_create(&SEAL),
        Err(CarrierVmCustodyError::LifecycleConflict)
    );
    assert!(
        ledger
            .stage2_record_snapshot(identity.record_id)
            .unwrap()
            .terminalized_by_vm_destroy
    );
    assert!(
        !vm.events
            .lock()
            .iter()
            .any(|event| event.starts_with("vm_released"))
    );
    vm.settle_ok.set(true);
    commit_destroy(&SEAL, &vm, generation).expect("retry commits the exact generation");
    assert_eq!(ledger.lock(&SEAL).lifecycle(), CarrierVmLifecycle::Vacant);
}

#[test]
fn aborted_create_returns_custody_to_vacant_without_reusing_the_generation() {
    let ledger = Ledger::new(&SEAL);
    let failed = ledger.begin_create(&SEAL).expect("begin failed VM create");
    ledger
        .abort_create(&SEAL, failed)
        .expect("failed backend create returns custody");
    let successor = ledger.begin_create(&SEAL).expect("retry VM create");
    assert_ne!(failed, successor);
    ledger
        .commit_create(&SEAL, successor, || {})
        .expect("publish retry generation");
    assert_eq!(ledger.live_generation(), Some(successor));
}

#[test]
fn commit_create_runs_its_live_hook_before_publication_and_only_for_the_exact_generation() {
    let ledger = Ledger::new(&SEAL);
    let generation = ledger.begin_create(&SEAL).expect("begin");
    let ran = std::cell::Cell::new(false);
    assert_eq!(
        ledger.commit_create(&SEAL, CarrierVmGeneration(generation.0 + 9), || ran
            .set(true)),
        Err(CarrierVmCustodyError::StaleGeneration)
    );
    assert!(
        !ran.get(),
        "a stale commit must not reset the successor's waits"
    );
    let seen = std::cell::Cell::new(None);
    ledger
        .commit_create(&SEAL, generation, || seen.set(Some(())))
        .expect("commit");
    assert!(seen.get().is_some());
    assert_eq!(ledger.live_generation(), Some(generation));
}

#[test]
fn backend_destroy_failure_preserves_live_custody_and_skips_release_publication() {
    let (ledger, generation) = live_ledger();
    let vm = TestVm::new(std::sync::Arc::clone(&ledger));
    vm.destroy_status.set(0xfae9_4001);
    assert_eq!(
        destroy_live(&vm),
        Err(CarrierVmDestroyError::Backend {
            status: Stage2Status::from_raw(0xfae9_4001),
            target: CarrierVmDestroyTarget::Live,
        })
    );
    assert_eq!(ledger.live_generation(), Some(generation));
    assert!(
        !vm.events
            .lock()
            .iter()
            .any(|event| event.starts_with("vm_released"))
    );
    assert_eq!(
        ledger.begin_create(&SEAL),
        Err(CarrierVmCustodyError::LifecycleConflict),
        "failed destroy must not admit a successor VM"
    );
}

#[test]
fn backend_destroy_success_publishes_release_before_vacant() {
    let (ledger, generation) = live_ledger();
    let vm = TestVm::new(std::sync::Arc::clone(&ledger));
    destroy_live(&vm).expect("destroy transaction succeeds");
    assert_eq!(
        vm.events.lock().last().map(String::as_str),
        Some(
            format!(
                "vm_released:{:?}",
                CarrierVmLifecycle::Destroying(generation)
            )
            .as_str()
        ),
        "release is published while the generation still bars a successor"
    );
    assert_eq!(
        vm.events.lock().first().map(String::as_str),
        Some("destroy_begun")
    );
    assert!(ledger.begin_create(&SEAL).is_ok());
}

#[test]
fn release_publication_blocks_successor_admission_until_complete() {
    let (ledger, generation) = live_ledger();
    let vm = std::sync::Arc::new(TestVm::new(std::sync::Arc::clone(&ledger)));
    let hold = std::sync::Arc::new(std::sync::Barrier::new(2));
    *vm.released_hold.lock() = Some(std::sync::Arc::clone(&hold));
    let first_vm = std::sync::Arc::clone(&vm);
    let first = std::thread::spawn(move || destroy_live(&first_vm));
    hold.wait();
    assert_eq!(
        ledger.lock(&SEAL).lifecycle(),
        CarrierVmLifecycle::Destroying(generation)
    );
    assert_eq!(
        ledger.begin_create(&SEAL),
        Err(CarrierVmCustodyError::LifecycleConflict)
    );
    hold.wait();
    assert_eq!(first.join().expect("destroy thread"), Ok(()));
    assert_eq!(ledger.lock(&SEAL).lifecycle(), CarrierVmLifecycle::Vacant);
}

#[test]
fn persistent_unmap_failure_retains_the_exact_record_for_retry() {
    let (ledger, generation) = live_ledger();
    let identity = ledger
        .register_stage2_record(&SEAL, stage2_spec(generation, 11))
        .expect("register exact stage-2 record");
    let second = ledger
        .register_stage2_record(
            &SEAL,
            CarrierStage2RecordSpec {
                ipa: 0x8000,
                host_addr: 0x5678_0000,
                ..stage2_spec(generation, 12)
            },
        )
        .expect("register second exact stage-2 record");
    assert_ne!(identity.record_id, second.record_id);
    let injected = CarrierStage2BackendError::HvReturn(0xfae9_4001);

    assert_eq!(
        ledger.retire_stage2_record_using(&SEAL, identity, |_, _| Err(injected)),
        CarrierStage2RetireOutcome::RetryPending(injected)
    );
    let retained = ledger
        .stage2_record_snapshot(identity.record_id)
        .expect("failed unmap record remains in carrier custody");
    assert_eq!(retained.vm_generation, generation);
    assert_eq!(retained.ipa, 0x4000);
    assert_eq!(retained.len, 0x4000);
    assert_eq!(retained.host_addr, 0x1234_0000);
    assert!(retained.mapped);
    assert!(retained.release_ipa);
    assert_eq!(retained.logical_owner, identity.logical_owner);
    assert_eq!(retained.retry_pending, Some(injected));

    assert_eq!(
        ledger.retire_stage2_record_using(&SEAL, identity, |_, _| Ok(())),
        CarrierStage2RetireOutcome::RetiredUnmapped
    );
    assert!(
        !ledger
            .stage2_record_snapshot(identity.record_id)
            .unwrap()
            .mapped
    );
}

#[test]
fn last_pin_drop_is_non_panicking_and_only_marks_retry_eligibility() {
    let (ledger, generation) = live_ledger();
    let identity = ledger
        .register_stage2_record(&SEAL, stage2_spec(generation, 21))
        .expect("register pinned record");
    let outcomes = std::sync::Arc::new(parking_lot::Mutex::new(Vec::new()));
    let venue = || {
        TestVenue(
            std::sync::Arc::downgrade(&ledger),
            std::sync::Arc::clone(&outcomes),
        )
    };
    let pin = ledger
        .pin_stage2_record(&SEAL, identity, venue())
        .expect("pin exact record");
    let unmap_calls = std::cell::Cell::new(0_u32);

    assert_eq!(
        ledger.retire_stage2_record_using(&SEAL, identity, |_, _| {
            unmap_calls.set(unmap_calls.get() + 1);
            Ok(())
        }),
        CarrierStage2RetireOutcome::DeferredActivePins
    );
    assert_eq!(unmap_calls.get(), 0);
    assert!(matches!(
        ledger.pin_stage2_record(&SEAL, identity, venue()),
        Err(CarrierStage2PinError::RetirementRequested)
    ));
    drop(pin);
    assert_eq!(*outcomes.lock(), vec![RecordPinRelease::ReadyToRetry]);
    let eligible = ledger
        .stage2_record_snapshot(identity.record_id)
        .expect("last-pin drop retains record");
    assert_eq!(eligible.pin_count, 0);
    assert!(eligible.retry_eligible);
    assert!(eligible.mapped);

    assert_eq!(
        ledger.retire_stage2_record_using(&SEAL, identity, |_, _| {
            unmap_calls.set(unmap_calls.get() + 1);
            Ok(())
        }),
        CarrierStage2RetireOutcome::RetiredUnmapped
    );
    assert_eq!(unmap_calls.get(), 1);
}

#[test]
fn pins_follow_the_exact_live_generation() {
    let ledger = std::sync::Arc::new(Ledger::new(&SEAL));
    let generation = ledger.begin_create(&SEAL).unwrap();
    let identity = ledger
        .register_stage2_record(&SEAL, stage2_spec(generation, 22))
        .unwrap();
    let outcomes = std::sync::Arc::new(parking_lot::Mutex::new(Vec::new()));
    let venue = || {
        TestVenue(
            std::sync::Arc::downgrade(&ledger),
            std::sync::Arc::clone(&outcomes),
        )
    };
    assert!(matches!(
        ledger.pin_stage2_record(&SEAL, identity, venue()),
        Err(CarrierStage2PinError::VmNotLive)
    ));
    ledger.commit_create(&SEAL, generation, || {}).unwrap();
    assert!(matches!(
        ledger.pin_stage2_record(
            &SEAL,
            CarrierStage2RecordIdentity {
                vm_generation: CarrierVmGeneration(generation.0 + 1),
                ..identity
            },
            venue()
        ),
        Err(CarrierStage2PinError::VmGenerationMismatch)
    ));
    let pin = ledger.pin_stage2_record(&SEAL, identity, venue()).unwrap();
    assert_eq!(
        ledger
            .stage2_record_snapshot(identity.record_id)
            .unwrap()
            .pin_count,
        1
    );
    drop(pin);
    assert_eq!(*outcomes.lock(), vec![RecordPinRelease::StillHeld]);
    assert_eq!(
        ledger
            .stage2_record_snapshot(identity.record_id)
            .unwrap()
            .pin_count,
        0
    );
}

#[test]
fn successful_vm_destroy_terminalizes_generation_without_post_destroy_unmap() {
    let (ledger, generation) = live_ledger();
    let first = ledger
        .register_stage2_record(&SEAL, stage2_spec(generation, 31))
        .expect("register first record");
    let second = ledger
        .register_stage2_record(
            &SEAL,
            CarrierStage2RecordSpec {
                ipa: 0xc000,
                host_addr: 0x9abc_0000,
                ..stage2_spec(generation, 32)
            },
        )
        .expect("register second record");
    let vm = TestVm::new(std::sync::Arc::clone(&ledger));
    destroy_live(&vm).expect("destroy exact generation");
    let post_destroy_unmaps = std::cell::Cell::new(0_u32);
    for identity in [first, second] {
        assert_eq!(
            ledger.retire_stage2_record_using(&SEAL, identity, |_, _| {
                post_destroy_unmaps.set(post_destroy_unmaps.get() + 1);
                Ok(())
            }),
            CarrierStage2RetireOutcome::TerminalizedByVmDestroy
        );
    }
    assert_eq!(post_destroy_unmaps.get(), 0);
}

#[test]
fn failed_vm_destroy_preserves_records_and_live_generation() {
    let (ledger, generation) = live_ledger();
    let identity = ledger
        .register_stage2_record(&SEAL, stage2_spec(generation, 41))
        .expect("register record");
    let before = ledger.stage2_record_snapshot(identity.record_id).unwrap();
    let vm = TestVm::new(std::sync::Arc::clone(&ledger));
    vm.destroy_status.set(0xfae9_4001);
    assert!(destroy_live(&vm).is_err());
    assert_eq!(ledger.live_generation(), Some(generation));
    assert_eq!(
        ledger.stage2_record_snapshot(identity.record_id),
        Some(before)
    );
    assert_eq!(
        ledger.retire_stage2_record_using(&SEAL, identity, |_, _| Ok(())),
        CarrierStage2RetireOutcome::RetiredUnmapped
    );
}

#[test]
fn cross_generation_same_key_rejects_old_vm_and_owner_identities() {
    let (ledger, first_generation) = live_ledger();
    let first = ledger
        .register_stage2_record(&SEAL, stage2_spec(first_generation, 51))
        .expect("register predecessor record");
    let vm = TestVm::new(std::sync::Arc::clone(&ledger));
    destroy_live(&vm).expect("destroy predecessor VM");
    let second_generation = ledger.begin_create(&SEAL).expect("begin successor create");
    ledger
        .commit_create(&SEAL, second_generation, || {})
        .expect("publish successor generation");
    let second = ledger
        .register_stage2_record(&SEAL, stage2_spec(second_generation, 52))
        .expect("register same-key successor");
    assert_ne!(first.record_id, second.record_id);
    let unmap_calls = std::cell::Cell::new(0_u32);
    assert_eq!(
        ledger.retire_stage2_record_using(
            &SEAL,
            CarrierStage2RecordIdentity {
                vm_generation: first_generation,
                ..second
            },
            |_, _| {
                unmap_calls.set(unmap_calls.get() + 1);
                Ok(())
            },
        ),
        CarrierStage2RetireOutcome::VmGenerationMismatch
    );
    assert_eq!(
        ledger.retire_stage2_record_using(
            &SEAL,
            CarrierStage2RecordIdentity {
                logical_owner: first.logical_owner,
                ..second
            },
            |_, _| {
                unmap_calls.set(unmap_calls.get() + 1);
                Ok(())
            },
        ),
        CarrierStage2RetireOutcome::OwnerGenerationMismatch
    );
    assert_eq!(unmap_calls.get(), 0);
    assert!(
        ledger
            .stage2_record_snapshot(second.record_id)
            .unwrap()
            .mapped
    );
}

#[test]
fn terminal_release_claim_aborts_for_retry_and_commits_removal_exactly_once() {
    let (ledger, generation) = live_ledger();
    let identity = ledger
        .register_stage2_record(&SEAL, stage2_spec(generation, 61))
        .expect("record");
    assert_eq!(
        ledger.claim_terminal_stage2_release(&SEAL, identity),
        Err(CarrierStage2RecordError::RecordNotTerminal),
        "a mapped record is not terminal"
    );
    assert_eq!(
        ledger.retire_stage2_record_using(&SEAL, identity, |_, _| Ok(())),
        CarrierStage2RetireOutcome::RetiredUnmapped
    );
    assert_eq!(
        ledger.claim_terminal_stage2_release(&SEAL, identity),
        Ok(Some((0x4000, 0x4000)))
    );
    assert_eq!(
        ledger.claim_terminal_stage2_release(&SEAL, identity),
        Err(CarrierStage2RecordError::ReleaseInFlight)
    );
    ledger.abort_terminal_stage2_release(&SEAL, identity);
    let snapshot = ledger.stage2_record_snapshot(identity.record_id).unwrap();
    assert!(snapshot.release_ipa && !snapshot.release_in_flight && snapshot.release_retry_pending);
    assert_eq!(
        ledger.claim_terminal_stage2_release(&SEAL, identity),
        Ok(Some((0x4000, 0x4000)))
    );
    ledger.commit_terminal_stage2_release(&SEAL, identity);
    assert!(ledger.stage2_record_snapshot(identity.record_id).is_none());
    assert_eq!(ledger.stage2_record_covering(0x4000, 0x4000), None);
    assert_eq!(
        ledger.claim_terminal_stage2_release(&SEAL, identity),
        Err(CarrierStage2RecordError::RecordNotFound),
        "removed identity cannot release twice"
    );
}

#[test]
fn terminal_release_claim_blocks_generation_rebind_until_abort() {
    let (ledger, generation) = live_ledger();
    let identity = ledger
        .register_stage2_record(&SEAL, stage2_spec(generation, 91))
        .expect("register G1 record");
    let vm = TestVm::new(std::sync::Arc::clone(&ledger));
    destroy_live(&vm).expect("destroy G1");
    let g2 = ledger.begin_create(&SEAL).expect("begin G2 replay");
    assert!(
        ledger
            .claim_terminal_stage2_release(&SEAL, identity)
            .expect("claim exact terminal release")
            .is_some()
    );
    let perms = stage2_spec(identity.vm_generation, 91).perms;
    assert_eq!(
        ledger.rebind_terminal_stage2_record(&SEAL, identity, 0x1234_0000, perms),
        Err(CarrierStage2RecordError::ReleaseInFlight)
    );
    ledger.abort_terminal_stage2_release(&SEAL, identity);
    let rebound = ledger
        .rebind_terminal_stage2_record(&SEAL, identity, 0x1234_0000, perms)
        .expect("rebind after abort");
    assert_eq!(rebound.vm_generation, g2);
    assert_eq!(rebound.logical_owner, identity.logical_owner);
    assert_eq!(ledger.stage2_record_covering(0x4000, 0x4000), Some(rebound));
    let old = ledger.stage2_record_snapshot(identity.record_id).unwrap();
    assert!(old.superseded_by_rebind && !old.release_ipa);
    assert_eq!(
        ledger.rebind_terminal_stage2_record(&SEAL, rebound, 0x1234_0000, perms),
        Err(CarrierStage2RecordError::RecordNotTerminal)
    );
}

#[test]
fn publish_removes_the_unpublished_record_on_a_failed_map_and_refuses_before_mapping() {
    let (ledger, generation) = live_ledger();
    let mapped = std::cell::Cell::new(0_u32);
    assert_eq!(
        ledger.publish_stage2_record_using(&SEAL, stage2_spec(generation, 81), |_| {
            mapped.set(mapped.get() + 1);
            Stage2Status::from_raw(0xfae9_4003)
        }),
        Err(Stage2PublishError::Map(Stage2Status::from_raw(0xfae9_4003)))
    );
    assert!(ledger.stage2_record_identities().is_empty());
    assert_eq!(ledger.stage2_record_covering(0x4000, 0x4000), None);
    assert_eq!(
        ledger.publish_stage2_record_using(
            &SEAL,
            stage2_spec(CarrierVmGeneration(generation.0 + 1), 82),
            |_| {
                mapped.set(mapped.get() + 1);
                Stage2Status::SUCCESS
            }
        ),
        Err(Stage2PublishError::Admission(
            CarrierStage2RecordError::VmGenerationMismatch
        ))
    );
    assert_eq!(
        mapped.get(),
        1,
        "a refused admission never reaches the backend"
    );
    let identity = ledger
        .publish_stage2_record_using(&SEAL, stage2_spec(generation, 83), |_| {
            Stage2Status::SUCCESS
        })
        .expect("publish");
    assert_eq!(
        ledger.stage2_record_covering(0x4000, 0x4000),
        Some(identity)
    );
    assert_eq!(ledger.stage2_record_covering(0x4000, 0x4001), None);
}

#[test]
fn logical_owners_and_record_ids_are_monotonic_and_distinct() {
    let (ledger, generation) = live_ledger();
    let a = ledger.allocate_logical_owner(&SEAL).unwrap();
    let b = ledger.allocate_logical_owner(&SEAL).unwrap();
    assert_ne!(a.id, b.id);
    assert!(b.generation > a.generation);
    let x = ledger
        .register_stage2_record(&SEAL, stage2_spec(generation, 1))
        .unwrap();
    let y = ledger
        .register_stage2_record(&SEAL, stage2_spec(generation, 2))
        .unwrap();
    assert!(y.record_id.0 > x.record_id.0);
    assert_eq!(
        ledger.remove_terminal_stage2_record(&SEAL, y),
        None,
        "a mapped record is not removable"
    );
    assert_eq!(
        ledger.register_stage2_record(
            &SEAL,
            CarrierStage2RecordSpec {
                len: 0,
                ..stage2_spec(generation, 3)
            }
        ),
        Err(CarrierStage2RecordError::InvalidExtent)
    );
}

#[test]
fn the_destroying_handle_locks_and_terminalizes_its_exact_generation() {
    let (ledger, generation) = live_ledger();
    let identity = ledger
        .register_stage2_record(&SEAL, stage2_spec(generation, 0x8000_0000_0000_0011))
        .expect("record");
    // Live: the destroying handle refuses, and terminalizes nothing.
    let refused = DestroyingLedger::scope(&ledger, generation, |destroying| {
        destroying
            .lock(&SEAL)
            .map(|guard| ((), guard.terminalized()))
    });
    assert_eq!(refused.err(), Some(CarrierVmCustodyError::StaleGeneration));
    assert!(
        !ledger
            .stage2_record_snapshot(identity.record_id)
            .unwrap()
            .terminalized_by_vm_destroy
    );
    ledger.begin_destroy(&SEAL, generation).unwrap();
    let locked = DestroyingLedger::scope(&ledger, generation, |destroying| {
        assert_eq!(destroying.generation(), generation);
        destroying
            .lock(&SEAL)
            .map(|guard| (guard.lifecycle(), guard.terminalized()))
    });
    assert_eq!(locked, Ok(CarrierVmLifecycle::Destroying(generation)));
    assert!(
        ledger
            .stage2_record_snapshot(identity.record_id)
            .unwrap()
            .terminalized_by_vm_destroy
    );
}

/// Review P0 on #3536 round 2: a refused destroy commit must keep the
/// carrier's released custody instead of dropping it while the physical
/// grants are unsettled (HVF's released custody owns fork-stock backing
/// arenas), and the exact Destroying generation must stay retriable.
#[test]
fn unsettled_physical_grants_keep_the_released_custody_alive() {
    let (ledger, generation) = live_ledger();
    let vm = TestVm::new(std::sync::Arc::clone(&ledger));
    vm.settle_ok.set(false);
    assert!(destroy_live(&vm).is_err());
    assert_eq!(
        ledger.lock(&SEAL).lifecycle(),
        CarrierVmLifecycle::Destroying(generation)
    );
    assert!(
        !vm.events
            .lock()
            .iter()
            .any(|event| event.starts_with("released-dropped")),
        "released custody dropped before the physical proof: {:?}",
        vm.events.lock()
    );
    assert!(ledger.has_parked_release());
    assert_eq!(
        ledger.abort_destroy(&SEAL, generation),
        Err(CarrierVmCustodyError::ReleasedCustodyParked),
        "released custody cannot return to Live"
    );

    // The retry: the same entry on the same Destroying generation takes the
    // parked custody back instead of releasing again, and commits.
    vm.events.lock().clear();
    vm.settle_ok.set(true);
    assert_eq!(commit_destroy(&SEAL, &vm, generation), Ok(()));
    let destroying = format!("{:?}", CarrierVmLifecycle::Destroying(generation));
    assert_eq!(
        *vm.events.lock(),
        vec![
            format!("join:{destroying}"),
            "settle".to_owned(),
            format!("released-dropped:{destroying}"),
            format!("vm_released:{destroying}"),
        ],
        "the retry releases nothing twice and drops the custody once, after the proof"
    );
    assert!(!ledger.has_parked_release());
    assert_eq!(ledger.lock(&SEAL).lifecycle(), CarrierVmLifecycle::Vacant);
}

/// Review P0 1 on #3536 round 3: after a refused physical proof, the
/// carrier's own destroy entry (HVF's carrier exit and execve rebuild call
/// `destroy_vm_with_custody` with the Live target) must retry the exact
/// Destroying generation's parked custody and reach Vacant, without a
/// second raw destroy or a second release.
#[test]
fn live_destroy_entry_retries_a_parked_destroying_generation_to_vacant() {
    let (ledger, generation) = live_ledger();
    let vm = TestVm::new(std::sync::Arc::clone(&ledger));
    vm.settle_ok.set(false);
    assert_eq!(
        destroy_live(&vm),
        Err(CarrierVmDestroyError::Transition {
            transition: "commit_destroy",
            error: CarrierVmCustodyError::UnsettledPhysicalGrants,
        })
    );
    assert!(ledger.has_parked_release());

    vm.events.lock().clear();
    vm.settle_ok.set(true);
    assert_eq!(destroy_live(&vm), Ok(()), "the carrier's entry retries");
    let destroying = format!("{:?}", CarrierVmLifecycle::Destroying(generation));
    assert_eq!(
        *vm.events.lock(),
        vec![
            format!("join:{destroying}"),
            "settle".to_owned(),
            format!("released-dropped:{destroying}"),
            format!("vm_released:{destroying}"),
        ],
        "no second raw destroy or release; the release publishes once before Vacant"
    );
    assert!(!ledger.has_parked_release());
    assert_eq!(ledger.lock(&SEAL).lifecycle(), CarrierVmLifecycle::Vacant);

    // Vacant is done: the entry has nothing left to destroy or publish.
    vm.events.lock().clear();
    assert_eq!(destroy_live(&vm), Ok(()));
    assert!(vm.events.lock().is_empty(), "{:?}", vm.events.lock());
}

/// Two live callers enter the production destroy protocol while the first
/// owns the release. A direct duplicate commit is refused without moving a
/// value; the second destroy enrols on the release edge and then succeeds.
#[test]
fn concurrent_destroy_and_commit_keep_one_release_owner() {
    let (ledger, generation) = live_ledger();
    let vm = std::sync::Arc::new(TestVm::new(std::sync::Arc::clone(&ledger)));
    let hold = std::sync::Arc::new(std::sync::Barrier::new(2));
    *vm.settle_hold.lock() = Some(std::sync::Arc::clone(&hold));
    let first_vm = std::sync::Arc::clone(&vm);
    let first = std::thread::spawn(move || destroy_live(&first_vm));
    hold.wait(); // The first caller owns Released and is inside the proof.

    assert!(commit_destroy(&SEAL, &*vm, generation).is_err());
    assert!(!ledger.has_parked_release());
    assert_eq!(
        ledger.lock(&SEAL).lifecycle(),
        CarrierVmLifecycle::Destroying(generation)
    );
    let second_vm = std::sync::Arc::clone(&vm);
    let resume = std::sync::Arc::new(std::sync::Barrier::new(2));
    *ledger.waiter_resume_hold.lock() = Some(std::sync::Arc::clone(&resume));
    let second = std::thread::spawn(move || destroy_live(&second_vm));
    ledger.wait_for_registered_waiter();
    hold.wait();
    assert_eq!(first.join().expect("first destroy thread"), Ok(()));
    resume.wait();
    let successor = ledger.begin_create(&SEAL).expect("admit successor");
    ledger
        .commit_create(&SEAL, successor, || {})
        .expect("publish successor");
    resume.wait();
    assert_eq!(second.join().expect("second destroy thread"), Ok(()));
    assert_eq!(
        ledger.lock(&SEAL).lifecycle(),
        CarrierVmLifecycle::Live(successor)
    );
    let events = vm.events.lock();
    assert_eq!(
        events.iter().filter(|event| *event == "destroy_vm").count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| *event == "release_destroyed")
            .count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| event.starts_with("released-dropped"))
            .count(),
        1
    );
}

#[test]
fn release_before_enrolment_probes_edge_and_keeps_generation() {
    let (ledger, generation) = live_ledger();
    let vm = std::sync::Arc::new(TestVm::new(std::sync::Arc::clone(&ledger)));
    let proof_hold = std::sync::Arc::new(std::sync::Barrier::new(2));
    let enrol_hold = std::sync::Arc::new(std::sync::Barrier::new(2));
    *vm.settle_hold.lock() = Some(std::sync::Arc::clone(&proof_hold));
    *ledger.before_enrol_hold.lock() = Some(std::sync::Arc::clone(&enrol_hold));
    let first_vm = std::sync::Arc::clone(&vm);
    let first = std::thread::spawn(move || destroy_live(&first_vm));
    proof_hold.wait();
    let second_vm = std::sync::Arc::clone(&vm);
    let second = std::thread::spawn(move || destroy_live(&second_vm));
    enrol_hold.wait(); // The second caller observed G1's release before enrolment.
    proof_hold.wait();
    assert_eq!(first.join().expect("first destroy thread"), Ok(()));
    let successor = ledger.begin_create(&SEAL).expect("admit successor");
    ledger
        .commit_create(&SEAL, successor, || {})
        .expect("publish successor");
    assert_ne!(generation, successor);
    enrol_hold.wait();
    assert_eq!(second.join().expect("second destroy thread"), Ok(()));
    assert_eq!(
        ledger.lock(&SEAL).lifecycle(),
        CarrierVmLifecycle::Live(successor)
    );
    assert_eq!(
        vm.events
            .lock()
            .iter()
            .filter(|event| *event == "destroy_vm")
            .count(),
        1
    );
}

#[test]
fn parked_retry_claim_loser_keeps_the_old_generation() {
    let (ledger, generation) = live_ledger();
    let vm = std::sync::Arc::new(TestVm::new(std::sync::Arc::clone(&ledger)));
    vm.settle_ok.set(false);
    assert!(destroy_live(&vm).is_err());
    assert!(ledger.has_parked_release());
    vm.settle_ok.set(true);

    let before_claim = std::sync::Arc::new(std::sync::Barrier::new(3));
    let conflict = std::sync::Arc::new(std::sync::Barrier::new(2));
    let proof = std::sync::Arc::new(std::sync::Barrier::new(2));
    *ledger.before_claim_hold.lock() = Some(std::sync::Arc::clone(&before_claim));
    *ledger.claim_conflict_hold.lock() = Some(std::sync::Arc::clone(&conflict));
    *vm.settle_hold.lock() = Some(std::sync::Arc::clone(&proof));

    let (results, received) = std::sync::mpsc::channel();
    let first_vm = std::sync::Arc::clone(&vm);
    let first_results = results.clone();
    let first = std::thread::spawn(move || first_results.send(destroy_live(&first_vm)).unwrap());
    let second_vm = std::sync::Arc::clone(&vm);
    let second = std::thread::spawn(move || results.send(destroy_live(&second_vm)).unwrap());
    before_claim.wait(); // Both production callers observed the same parked generation.
    proof.wait(); // The winner owns release and is inside physical proof.
    conflict.wait(); // The loser attempted claim and saw in-flight release.
    proof.wait();
    assert_eq!(received.recv().expect("winner result"), Ok(()));
    let successor = ledger.begin_create(&SEAL).expect("admit successor");
    ledger
        .commit_create(&SEAL, successor, || {})
        .expect("publish successor");
    assert_ne!(generation, successor);
    let successor_proof = std::sync::Arc::new(std::sync::Barrier::new(2));
    *vm.settle_hold.lock() = Some(std::sync::Arc::clone(&successor_proof));
    let successor_vm = std::sync::Arc::clone(&vm);
    let successor_destroy = std::thread::spawn(move || destroy_live(&successor_vm));
    successor_proof.wait(); // The successor is Releasing; its owner cannot publish yet.
    conflict.wait();
    assert_eq!(received.recv().expect("loser result"), Ok(()));
    assert_eq!(
        ledger.lock(&SEAL).lifecycle(),
        CarrierVmLifecycle::Destroying(successor)
    );
    successor_proof.wait();
    assert_eq!(successor_destroy.join().expect("successor destroy"), Ok(()));
    first.join().expect("first destroy thread");
    second.join().expect("second destroy thread");
    assert_eq!(ledger.lock(&SEAL).lifecycle(), CarrierVmLifecycle::Vacant);
    assert_eq!(
        vm.events
            .lock()
            .iter()
            .filter(|event| *event == "destroy_vm")
            .count(),
        2
    );
}

#[test]
fn raw_destroy_in_flight_refuses_a_second_commit() {
    let (ledger, generation) = live_ledger();
    let vm = std::sync::Arc::new(TestVm::new(std::sync::Arc::clone(&ledger)));
    let hold = std::sync::Arc::new(std::sync::Barrier::new(2));
    *vm.destroy_hold.lock() = Some(std::sync::Arc::clone(&hold));
    let first_vm = std::sync::Arc::clone(&vm);
    let first = std::thread::spawn(move || destroy_live(&first_vm));
    hold.wait();
    assert!(commit_destroy(&SEAL, &*vm, generation).is_err());
    assert!(ledger.abort_destroy(&SEAL, generation).is_err());
    assert!(!ledger.has_parked_release());
    hold.wait();
    assert_eq!(first.join().expect("destroy thread"), Ok(()));
    let events = vm.events.lock();
    assert_eq!(
        events
            .iter()
            .filter(|event| *event == "release_destroyed")
            .count(),
        1
    );
}

#[test]
fn release_refusal_reenters_through_the_live_destroy_entry() {
    let (ledger, generation) = live_ledger();
    let vm = TestVm::new(std::sync::Arc::clone(&ledger));
    vm.release_ok.set(false);
    assert_eq!(
        destroy_live(&vm),
        Err(CarrierVmDestroyError::Transition {
            transition: "commit_destroy",
            error: CarrierVmCustodyError::LifecycleConflict,
        })
    );
    assert_eq!(
        ledger.lock(&SEAL).lifecycle(),
        CarrierVmLifecycle::Destroying(generation)
    );
    vm.events.lock().clear();
    vm.release_ok.set(true);
    assert_eq!(destroy_live(&vm), Ok(()));
    assert_eq!(ledger.lock(&SEAL).lifecycle(), CarrierVmLifecycle::Vacant);
    let events = vm.events.lock();
    assert!(!events.iter().any(|event| event == "destroy_vm"));
    assert_eq!(
        events
            .iter()
            .filter(|event| *event == "release_destroyed")
            .count(),
        1
    );
}

/// Review P0 2 on #3536 round 3: a ledger dropped while a refused commit's
/// released custody is parked must not free it (HVF's owns fork-stock
/// backing, which only the physical proof may release): the custody leaks.
#[test]
fn dropping_a_ledger_with_parked_custody_leaks_it_instead_of_freeing() {
    let (ledger, generation) = live_ledger();
    let vm = TestVm::new(std::sync::Arc::clone(&ledger));
    vm.settle_ok.set(false);
    assert!(destroy_live(&vm).is_err());
    assert!(ledger.has_parked_release());
    let events = std::sync::Arc::clone(&vm.events);
    events.lock().clear();
    drop(vm);
    drop(ledger);
    assert!(
        !events
            .lock()
            .iter()
            .any(|event| event.starts_with("released-dropped")),
        "parked custody freed without its physical proof: {:?}",
        events.lock()
    );
    let _ = generation;
}

/// The ledger as the fork stock's frame venue (#4102 L6a-2 step 1), moved
/// from HVF's `ForkStockHostCustody::physical_ptr` and `lifecycle_window`.
/// A brand that promises host-backed records; these tests register records
/// only over [`Backing`] buffers that outlive the ledger's use.
struct BackedBrand;
impl CarrierCustodyBrand for BackedBrand {
    type Seal = TestSeal;
    type Released = ();
}
// SAFETY: the venue tests register records only over live `Backing` buffers.
unsafe impl HostBackedRecords for BackedBrand {}

const VENUE_BYTES: usize = 0x1_0000;

#[repr(C, align(16384))]
struct Backing(core::cell::UnsafeCell<[u8; VENUE_BYTES]>);

impl Backing {
    fn new() -> Box<Self> {
        Box::new(Self(core::cell::UnsafeCell::new([0; VENUE_BYTES])))
    }
    fn host(&self) -> usize {
        self.0.get() as usize
    }
}

fn backed_ledger() -> (CarrierVmLedger<BackedBrand>, CarrierVmGeneration) {
    let ledger = CarrierVmLedger::<BackedBrand>::new(&SEAL);
    let generation = ledger.begin_create(&SEAL).expect("begin VM create");
    ledger
        .commit_create(&SEAL, generation, || {})
        .expect("publish VM generation");
    (ledger, generation)
}

fn backed_spec(
    vm_generation: CarrierVmGeneration,
    ipa: u64,
    host_addr: usize,
    mapped: bool,
) -> CarrierStage2RecordSpec {
    CarrierStage2RecordSpec {
        ipa,
        len: VENUE_BYTES,
        host_addr,
        mapped,
        ..stage2_spec(vm_generation, 91)
    }
}

#[test]
fn ledger_venue_answers_only_a_span_one_mapped_host_backed_record_covers() {
    use carrick_hal::fork_stock::frame_venue::{ForkFrameVenue, physical_ptr};
    let backing = Backing::new();
    let (ledger, generation) = backed_ledger();
    let ipa = 0x7_0000_0000;
    ledger
        .register_stage2_record(&SEAL, backed_spec(generation, ipa, backing.host(), true))
        .expect("register a host-backed record");

    let frame = FrameGpa::new(ipa + 0x3000);
    assert_eq!(
        ledger
            .frame_host(frame, 4096)
            .map(|host| host.as_ptr() as usize),
        Some(backing.host() + 0x3000)
    );
    assert_eq!(
        physical_ptr::<[u8; 4096]>(&ledger, frame).map(|ptr| ptr as usize),
        Ok(backing.host() + 0x3000)
    );
    // The last whole frame, and one that runs a byte past the record.
    assert!(
        ledger
            .frame_host(FrameGpa::new(ipa + VENUE_BYTES as u64 - 4096), 4096)
            .is_some()
    );
    assert_eq!(
        ledger.frame_host(FrameGpa::new(ipa + VENUE_BYTES as u64 - 4095), 4096),
        None,
        "a span past the record's end was answered"
    );
    assert_eq!(ledger.frame_host(FrameGpa::new(ipa - 4096), 4096), None);
    // An empty span names no byte: not at the record's base, and not one
    // past its end, where it would answer a pointer past the record.
    assert_eq!(ledger.frame_host(FrameGpa::new(ipa), 0), None);
    assert_eq!(
        ledger.frame_host(FrameGpa::new(ipa + VENUE_BYTES as u64), 0),
        None,
        "an empty span one past the record was answered"
    );

    // An unmapped record at another IPA answers nothing.
    let unmapped = 0x7_1000_0000;
    ledger
        .register_stage2_record(
            &SEAL,
            backed_spec(generation, unmapped, backing.host(), false),
        )
        .expect("register an unmapped record");
    assert_eq!(
        ledger.frame_host(FrameGpa::new(unmapped), 4096),
        None,
        "an unmapped record was answered"
    );

    // The venue never meets a mapped record without host backing: the
    // ledger refuses to admit one.
    assert_eq!(
        ledger.register_stage2_record(&SEAL, backed_spec(generation, 0x7_2000_0000, 0, true)),
        Err(CarrierStage2RecordError::InvalidExtent)
    );
}

#[test]
fn ledger_lifecycle_window_is_a_whole_record_inside_the_dynamic_metadata_aperture() {
    use carrick_el1_abi::{
        EL1_DYNAMIC_METADATA_BASE, EL1_DYNAMIC_METADATA_SIZE, ForkLifecycleLoan,
    };
    use carrick_guest_arch::KernelVa;
    use carrick_hal::fork_stock::frame_venue::{ForkFrameVenue, lifecycle_window};

    let life = ForkLifecycleLoan::ARM_DEFAULT;
    let record_base = life.page.raw();
    assert!(record_base >= EL1_DYNAMIC_METADATA_BASE);

    // Inside the aperture: the window is the whole record, and it clears
    // the loan's record in place.
    let backing = Backing::new();
    let (ledger, generation) = backed_ledger();
    ledger
        .register_stage2_record(
            &SEAL,
            backed_spec(generation, record_base, backing.host(), true),
        )
        .expect("register a dynamic metadata record");
    // SAFETY (every call below): the backing buffer is the record's
    // read-write host span, outlives every window, and nothing else
    // touches it.
    let window = unsafe { lifecycle_window(&ledger, life) }
        .expect("a record inside the aperture holds the loan");
    assert!(window.is_zero(life));
    // SAFETY: the backing buffer is the record's host span.
    unsafe { (backing.host() as *mut u8).add(0x10).write(0x9c) };
    assert!(!window.is_zero(life));
    assert!(window.clear(life).is_cleared());
    assert!(window.is_zero(life));
    assert_eq!(
        ledger.retained_metadata(life.page, 64),
        Some((
            core::ptr::NonNull::new(backing.host() as *mut u8).unwrap(),
            record_base,
            VENUE_BYTES
        ))
    );
    assert_eq!(
        ledger.retained_metadata(KernelVa::new(record_base + VENUE_BYTES as u64), 0),
        None,
        "an empty span one past the record answered the record"
    );

    // A malformed loan (its page is not 16 KiB aligned) is refused even
    // though a record covers it.
    let skewed = ForkLifecycleLoan {
        page: KernelVa::new(life.page.raw() + 0x1000),
        controls: life.controls,
    };
    assert!(
        unsafe { lifecycle_window(&ledger, skewed) }.is_none(),
        "a malformed loan was answered"
    );

    // The same record shape straddling the aperture's end is refused.
    let straddle = EL1_DYNAMIC_METADATA_BASE + EL1_DYNAMIC_METADATA_SIZE - 0x8000;
    let straddle_backing = Backing::new();
    let (straddling, generation) = backed_ledger();
    straddling
        .register_stage2_record(
            &SEAL,
            backed_spec(generation, straddle, straddle_backing.host(), true),
        )
        .expect("register a straddling record");
    assert_eq!(
        straddling.retained_metadata(KernelVa::new(straddle), 64),
        None,
        "a record straddling the aperture's end was answered"
    );

    // A record below the aperture holding a loan-shaped range is refused.
    let below = EL1_DYNAMIC_METADATA_BASE - 0x10_0000;
    let below_backing = Backing::new();
    let (low, generation) = backed_ledger();
    low.register_stage2_record(
        &SEAL,
        backed_spec(generation, below, below_backing.host(), true),
    )
    .expect("register a record below the aperture");
    assert_eq!(
        low.retained_metadata(KernelVa::new(below), 64),
        None,
        "a record below the aperture was answered"
    );
}
