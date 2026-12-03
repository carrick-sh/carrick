//! External carrier probe for the neutral destroy protocol (#3368 S3-P2a
//! cluster 6, review P0s on #3536).
//!
//! Round 1: a carrier of its own brand holding two ledgers could return,
//! from `release_destroyed`, a terminalization proof minted by a decoy
//! ledger. Round 3 makes that a type error: the proof is branded with the
//! destroy round's invariant lifetime, and only the `DestroyingLedger`
//! handle `commit_destroy` gives the carrier for the target can mint it
//! (the `compile_fail` doctests in `carrier_custody.rs` pin the decoy, the
//! hand-built handle, the swapped proof and the replayed proof). What
//! remains at runtime is driven here from outside the crate:
//!
//! - a carrier that holds a decoy can only terminalize the target, and the
//!   decoy is untouched;
//! - a refusal after the carrier released its custody (here a carrier that
//!   un-terminalizes a record under the terminal lock) keeps that custody
//!   alive, parked in the target ledger, retains the exact Destroying
//!   generation, refuses Live, and the retry through `commit_destroy`
//!   succeeds and drops the custody exactly once.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::sync::atomic::{AtomicUsize, Ordering};

use carrick_aarch64::carrier_custody::{
    CarrierCustodyBrand, CarrierVmCustodyError, CarrierVmHandle, CarrierVmLedger,
    CarrierVmLifecycle, DestroyingLedger, DestroyingTerminalized, UnsettledPhysicalGrants,
    commit_destroy,
};
use carrick_aarch64::stage2::Stage2Status;
use carrick_core::mm::retirement::{
    CarrierLogicalOwner, CarrierStage2RecordId, CarrierStage2RecordSpec, CarrierVmGeneration,
};

struct ProbeBrand;
struct ProbeSeal(());
const SEAL: ProbeSeal = ProbeSeal(());
impl CarrierCustodyBrand for ProbeBrand {
    type Seal = ProbeSeal;
    type Released = Released;
}

type Ledger = CarrierVmLedger<ProbeBrand>;

/// Released custody whose drop is counted.
struct Released(std::sync::Arc<AtomicUsize>);
impl Drop for Released {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// A carrier whose `ledger()` is the target, holding a decoy of the same
/// brand at the same Destroying generation.
struct CrossLedgerVm {
    target: Ledger,
    decoy: Ledger,
    /// A record the carrier un-terminalizes under the terminal lock.
    sabotage: std::cell::Cell<Option<CarrierStage2RecordId>>,
    releases: AtomicUsize,
    dropped: std::sync::Arc<AtomicUsize>,
}

impl CrossLedgerVm {
    fn new(target: Ledger, decoy: Ledger) -> Self {
        Self {
            target,
            decoy,
            sabotage: std::cell::Cell::new(None),
            releases: AtomicUsize::new(0),
            dropped: std::sync::Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl CarrierVmHandle for CrossLedgerVm {
    type Brand = ProbeBrand;

    fn ledger(&self, _seal: &ProbeSeal) -> &Ledger {
        &self.target
    }

    fn destroy_vm(&self, _seal: &ProbeSeal) -> Stage2Status {
        Stage2Status::from_raw(0)
    }

    fn destroy_begun(&self, _seal: &ProbeSeal) {}

    fn join_physical_callbacks(&self, _seal: &ProbeSeal) {}

    fn release_destroyed<'id>(
        &self,
        seal: &ProbeSeal,
        destroying: DestroyingLedger<'id, '_, ProbeBrand>,
    ) -> Result<(Released, DestroyingTerminalized<'id>), CarrierVmCustodyError> {
        // The decoy is reachable, but only through a plain lock, which
        // mints no proof; the one proof is the target handle's.
        drop(self.decoy.lock(seal));
        let mut guard = destroying.lock(seal)?;
        if let Some(id) = self.sabotage.get() {
            guard
                .record_mut(id)
                .expect("sabotaged record")
                .snapshot
                .terminalized_by_vm_destroy = false;
        }
        self.releases.fetch_add(1, Ordering::SeqCst);
        Ok((
            Released(std::sync::Arc::clone(&self.dropped)),
            guard.terminalized(),
        ))
    }

    fn settle_physical_grants(&self, _seal: &ProbeSeal) -> Result<(), UnsettledPhysicalGrants> {
        Ok(())
    }

    fn vm_released(&self, _seal: &ProbeSeal) {}
}

fn live() -> (Ledger, CarrierVmGeneration) {
    let ledger = Ledger::new(&SEAL);
    let generation = ledger.begin_create(&SEAL).expect("begin create");
    ledger
        .commit_create(&SEAL, generation, || {})
        .expect("publish Live");
    (ledger, generation)
}

fn register_mapped(ledger: &Ledger, generation: CarrierVmGeneration) -> CarrierStage2RecordId {
    ledger
        .register_stage2_record(
            &SEAL,
            CarrierStage2RecordSpec {
                vm_generation: generation,
                ipa: 0x7fff_c000_0000,
                len: 0x20_0000,
                host_addr: 0xffff_8000_dead_0000,
                mapped: true,
                backend_map_installed: true,
                release_ipa: true,
                perms: 0b11,
                logical_owner: Some(CarrierLogicalOwner {
                    id: 0x8000_0000_0000_0007,
                    generation: 0xfeed_0000_0000_0001,
                }),
            },
        )
        .expect("admit a mapped Live record")
        .record_id
}

/// A ledger Live then Destroying at its first generation, with one mapped
/// stage-2 record of that generation.
fn destroying_with_mapped_record() -> (Ledger, CarrierVmGeneration, CarrierStage2RecordId) {
    let (ledger, generation) = live();
    let record = register_mapped(&ledger, generation);
    ledger
        .begin_destroy(&SEAL, generation)
        .expect("Live -> Destroying");
    (ledger, generation, record)
}

fn has_live_mapped_record(ledger: &Ledger) -> bool {
    ledger.stage2_record_identities().iter().any(|identity| {
        ledger
            .stage2_record_snapshot(identity.record_id)
            .is_some_and(|snapshot| snapshot.mapped && !snapshot.terminalized_by_vm_destroy)
    })
}

#[test]
fn a_carrier_holding_a_decoy_terminalizes_only_the_target() {
    let (target, generation, _) = destroying_with_mapped_record();
    let (decoy, decoy_generation, _) = destroying_with_mapped_record();
    assert_eq!(generation, decoy_generation, "same Destroying generation");
    let vm = CrossLedgerVm::new(target, decoy);

    assert_eq!(commit_destroy(&SEAL, &vm, generation), Ok(()));
    assert_eq!(
        vm.target.lock(&SEAL).lifecycle(),
        CarrierVmLifecycle::Vacant
    );
    assert!(!has_live_mapped_record(&vm.target));
    assert_eq!(vm.dropped.load(Ordering::SeqCst), 1);
    assert_eq!(
        vm.decoy.lock(&SEAL).lifecycle(),
        CarrierVmLifecycle::Destroying(generation),
        "the decoy is untouched"
    );
    assert!(has_live_mapped_record(&vm.decoy), "the decoy is untouched");
}

#[test]
fn a_refused_commit_keeps_released_custody_and_the_retry_commits() {
    let (target, generation, record) = destroying_with_mapped_record();
    let (decoy, _, _) = destroying_with_mapped_record();
    let vm = CrossLedgerVm::new(target, decoy);
    vm.sabotage.set(Some(record));

    assert_eq!(
        commit_destroy(&SEAL, &vm, generation),
        Err(CarrierVmCustodyError::UnterminalizedRecord),
        "Vacant must not be published over a live record"
    );
    assert_eq!(
        vm.dropped.load(Ordering::SeqCst),
        0,
        "the refusal must not drop the released custody"
    );
    assert!(vm.target.has_parked_release());
    assert_eq!(
        vm.target.lock(&SEAL).lifecycle(),
        CarrierVmLifecycle::Destroying(generation)
    );
    assert_eq!(
        vm.target.abort_destroy(&SEAL, generation),
        Err(CarrierVmCustodyError::ReleasedCustodyParked),
        "released custody cannot return to Live"
    );
    assert_eq!(
        vm.target.begin_create(&SEAL),
        Err(CarrierVmCustodyError::LifecycleConflict),
        "no successor is admitted"
    );
    assert!(
        !vm.decoy.has_parked_release(),
        "custody parks in the target"
    );

    // Retry through the same entry: the parked custody is taken back, the
    // generation re-terminalized, and the carrier releases nothing twice.
    assert_eq!(commit_destroy(&SEAL, &vm, generation), Ok(()));
    assert_eq!(vm.releases.load(Ordering::SeqCst), 1);
    assert_eq!(vm.dropped.load(Ordering::SeqCst), 1);
    assert!(!vm.target.has_parked_release());
    assert!(!has_live_mapped_record(&vm.target));
    assert_eq!(
        vm.target.lock(&SEAL).lifecycle(),
        CarrierVmLifecycle::Vacant
    );
}
