//! External carrier probe for the neutral destroy protocol (#3368 S3-P2a
//! cluster 6, review P0 on #3536). A carrier crate of its own brand holds
//! two ledgers and returns, from `release_destroyed`, the terminalization
//! proof minted by a decoy ledger in the same Destroying generation. The
//! target ledger's mapped stage-2 record was never terminalized, so
//! `commit_destroy` must refuse the foreign proof and retain the exact
//! Destroying generation: publishing Vacant would let a successor be
//! admitted over a live record. A carrier that replays a proof its own
//! ledger minted in an earlier Destroying round of the same generation is
//! refused the same way, by the record check under the Vacant publish.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use carrick_aarch64::carrier_custody::{
    CarrierCustodyBrand, CarrierVmCustodyError, CarrierVmHandle, CarrierVmLedger,
    CarrierVmLifecycle, DestroyingTerminalized, UnsettledPhysicalGrants, commit_destroy,
};
use carrick_aarch64::stage2::Stage2Status;
use carrick_core::mm::retirement::{
    CarrierLogicalOwner, CarrierStage2RecordSpec, CarrierVmGeneration,
};

struct ProbeBrand;
struct ProbeSeal(());
const SEAL: ProbeSeal = ProbeSeal(());
impl CarrierCustodyBrand for ProbeBrand {
    type Seal = ProbeSeal;
}

type Ledger = CarrierVmLedger<ProbeBrand>;

/// Where a probe carrier's `release_destroyed` gets its proof.
enum ProofSource {
    /// `lock_destroying` on the target, as HVF does.
    Target,
    /// `lock_destroying` on the decoy ledger of the same brand.
    Decoy,
    /// A proof the target minted in an earlier Destroying round.
    Stashed(std::cell::RefCell<Option<DestroyingTerminalized>>),
}

/// A carrier whose `ledger()` is the target.
struct CrossLedgerVm {
    target: Ledger,
    decoy: Ledger,
    source: ProofSource,
}

impl CarrierVmHandle for CrossLedgerVm {
    type Brand = ProbeBrand;
    type Released = ();

    fn ledger(&self, _seal: &ProbeSeal) -> &Ledger {
        &self.target
    }

    fn destroy_vm(&self, _seal: &ProbeSeal) -> Stage2Status {
        Stage2Status::from_raw(0)
    }

    fn destroy_begun(&self, _seal: &ProbeSeal) {}

    fn join_physical_callbacks(&self, _seal: &ProbeSeal) {}

    fn release_destroyed(
        &self,
        seal: &ProbeSeal,
        generation: CarrierVmGeneration,
    ) -> Result<((), DestroyingTerminalized), CarrierVmCustodyError> {
        let ledger = match &self.source {
            ProofSource::Target => &self.target,
            ProofSource::Decoy => &self.decoy,
            ProofSource::Stashed(proof) => {
                let proof = proof.borrow_mut().take().expect("a stashed proof");
                return Ok(((), proof));
            }
        };
        let guard = ledger.lock_destroying(seal, generation)?;
        let proof = guard.terminalized().expect("lock_destroying mints a proof");
        Ok(((), proof))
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

fn register_mapped(ledger: &Ledger, generation: CarrierVmGeneration) {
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
        .expect("admit a mapped Live record");
}

/// A ledger Live then Destroying at its first generation, with one mapped
/// stage-2 record of that generation.
fn destroying_with_mapped_record() -> (Ledger, CarrierVmGeneration) {
    let (ledger, generation) = live();
    register_mapped(&ledger, generation);
    ledger
        .begin_destroy(&SEAL, generation)
        .expect("Live -> Destroying");
    (ledger, generation)
}

fn target_has_live_mapped_record(ledger: &Ledger) -> bool {
    ledger.stage2_record_identities().iter().any(|identity| {
        ledger
            .stage2_record_snapshot(identity.record_id)
            .is_some_and(|snapshot| snapshot.mapped && !snapshot.terminalized_by_vm_destroy)
    })
}

#[test]
fn commit_destroy_refuses_a_terminalization_proof_minted_by_another_ledger() {
    let (target, generation) = destroying_with_mapped_record();
    let (decoy, decoy_generation) = destroying_with_mapped_record();
    assert_eq!(generation, decoy_generation, "same Destroying generation");
    let vm = CrossLedgerVm {
        target,
        decoy,
        source: ProofSource::Decoy,
    };

    let result = commit_destroy(&SEAL, &vm, generation);

    assert_eq!(
        result,
        Err(CarrierVmCustodyError::ForeignLedgerProof),
        "a decoy's proof must not authorize the target's destroy"
    );
    assert_eq!(
        vm.target.lock(&SEAL).lifecycle(),
        CarrierVmLifecycle::Destroying(generation),
        "the exact Destroying generation is retained"
    );
    assert!(
        target_has_live_mapped_record(&vm.target),
        "the target's record was never terminalized"
    );
    assert_eq!(
        vm.target.begin_create(&SEAL),
        Err(CarrierVmCustodyError::LifecycleConflict),
        "no successor is admitted over the live record"
    );
}

#[test]
fn commit_destroy_accepts_the_target_ledgers_own_proof() {
    let (target, generation) = destroying_with_mapped_record();
    let (decoy, _) = destroying_with_mapped_record();
    let vm = CrossLedgerVm {
        target,
        decoy,
        source: ProofSource::Target,
    };

    assert_eq!(commit_destroy(&SEAL, &vm, generation), Ok(()));
    assert_eq!(
        vm.target.lock(&SEAL).lifecycle(),
        CarrierVmLifecycle::Vacant
    );
    assert!(!target_has_live_mapped_record(&vm.target));
    assert_eq!(
        vm.decoy.lock(&SEAL).lifecycle(),
        CarrierVmLifecycle::Destroying(generation),
        "the decoy is untouched"
    );
}

#[test]
fn commit_destroy_refuses_a_replayed_proof_from_an_earlier_destroying_round() {
    let (target, generation) = live();
    let (decoy, _) = live();
    // The ledger stays at one address for the whole test, so the replayed
    // proof carries the target's own identity.
    let vm = CrossLedgerVm {
        target,
        decoy,
        source: ProofSource::Stashed(std::cell::RefCell::new(None)),
    };
    vm.target
        .begin_destroy(&SEAL, generation)
        .expect("first Live -> Destroying");
    let stashed = vm
        .target
        .lock_destroying(&SEAL, generation)
        .expect("first terminal lock")
        .terminalized()
        .expect("lock_destroying mints a proof");
    let ProofSource::Stashed(slot) = &vm.source else {
        unreachable!()
    };
    *slot.borrow_mut() = Some(stashed);
    vm.target
        .abort_destroy(&SEAL, generation)
        .expect("backend destroy failed: Destroying -> Live");
    register_mapped(&vm.target, generation);
    vm.target
        .begin_destroy(&SEAL, generation)
        .expect("second Live -> Destroying");

    assert_eq!(
        commit_destroy(&SEAL, &vm, generation),
        Err(CarrierVmCustodyError::UnterminalizedRecord),
        "a proof from before the record was admitted must not authorize Vacant"
    );
    assert_eq!(
        vm.target.lock(&SEAL).lifecycle(),
        CarrierVmLifecycle::Destroying(generation)
    );
    assert!(target_has_live_mapped_record(&vm.target));
}
