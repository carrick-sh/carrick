//! # Carrier VM custody behind a VM-handle trait (#3368 S3-P2a, cluster 6)
//!
//! The monotonic lifecycle authority over a carrier's hardware VM and the
//! exact stage-2 record table bound into it. A carrier owns one
//! [`CarrierVmLedger`] per VM slot; the ledger tracks VM generations
//! (`Vacant → Creating → Live → Destroying → Vacant`), every stage-2 record
//! the carrier published into a generation, and the pins and retirements on
//! those records.
//!
//! The hypervisor handle itself stays in the carrier. Everything the
//! custody protocol needs from it is behind [`CarrierVmHandle`]: the raw
//! destroy, and the carrier's own custody that must be retired with a VM
//! generation (its callback joins, its terminal release and its physical
//! proof). [`destroy_vm_with_custody`] and [`commit_destroy`] are the one
//! implementation of the destroy protocol every carrier runs.
//!
//! ## Sealing
//!
//! The ledger is branded with its carrier's [`CarrierCustodyBrand`]. Every
//! constructor and mutator, and every [`CarrierVmHandle`] method, takes the
//! brand's [`CarrierCustodyBrand::Seal`]. A carrier keeps its brand and seal
//! crate-private, so no other crate can build, edit or drive its custody:
//!
//! ```
//! use carrick_aarch64::carrier_custody::{CarrierCustodyBrand, CarrierVmLedger};
//! struct Brand;
//! struct Seal(());
//! impl CarrierCustodyBrand for Brand {
//!     type Seal = Seal;
//!     type Released = ();
//! }
//! let ledger = CarrierVmLedger::<Brand>::new(&Seal(()));
//! let generation = ledger.begin_create(&Seal(())).unwrap();
//! ledger.commit_create(&Seal(()), generation, || {}).unwrap();
//! assert_eq!(ledger.live_generation(), Some(generation));
//! ```
//!
//! A brand's ledger cannot be built or advanced without that brand's seal:
//!
//! ```compile_fail,E0308
//! use carrick_aarch64::carrier_custody::{CarrierCustodyBrand, CarrierVmLedger};
//! struct Brand;
//! struct Seal(());
//! impl CarrierCustodyBrand for Brand {
//!     type Seal = Seal;
//!     type Released = ();
//! }
//! struct Other;
//! let _ = CarrierVmLedger::<Brand>::new(&Other);
//! ```
//!
//! A generic caller cannot conjure any brand's seal:
//!
//! ```compile_fail,E0308
//! use carrick_aarch64::carrier_custody::{CarrierCustodyBrand, CarrierVmLedger};
//! fn forge<B: CarrierCustodyBrand>(ledger: &CarrierVmLedger<B>) {
//!     let _ = ledger.begin_create(&());
//! }
//! ```
//!
//! The state is private: no field-wise construction or edit.
//!
//! ```compile_fail,E0451
//! use carrick_aarch64::carrier_custody::CarrierVmLedger;
//! struct Brand;
//! impl carrick_aarch64::carrier_custody::CarrierCustodyBrand for Brand {
//!     type Seal = ();
//!     type Released = ();
//! }
//! let _ = CarrierVmLedger::<Brand> { state: todo!(), parked: todo!(), brand: todo!() };
//! ```
//!
//! ## Destroy terminalization is bound to the target ledger
//!
//! [`commit_destroy`] hands the carrier's
//! [`CarrierVmHandle::release_destroyed`] a [`DestroyingLedger`] for the
//! ledger it destroys, branded with a fresh invariant lifetime `'id`. Only
//! that handle mints the [`DestroyingTerminalized<'id>`] proof the carrier
//! must return, so a proof minted by another ledger (a decoy of the same
//! brand, or an earlier destroy round) is a type error. A plain lock mints
//! no proof:
//!
//! ```compile_fail,E0599
//! use carrick_aarch64::carrier_custody::{CarrierCustodyBrand, CarrierVmLedger};
//! struct Brand;
//! struct Seal(());
//! impl CarrierCustodyBrand for Brand {
//!     type Seal = Seal;
//!     type Released = ();
//! }
//! let decoy = CarrierVmLedger::<Brand>::new(&Seal(()));
//! let _ = decoy.lock(&Seal(())).terminalized();
//! ```
//!
//! The terminal lock itself is the ledger's own, so a carrier cannot open
//! one on a decoy:
//!
//! ```compile_fail,E0624
//! use carrick_aarch64::carrier_custody::{CarrierCustodyBrand, CarrierVmLedger};
//! use carrick_core::mm::retirement::CarrierVmGeneration;
//! struct Brand;
//! struct Seal(());
//! impl CarrierCustodyBrand for Brand {
//!     type Seal = Seal;
//!     type Released = ();
//! }
//! let decoy = CarrierVmLedger::<Brand>::new(&Seal(()));
//! let _ = decoy.lock_destroying(CarrierVmGeneration(1));
//! ```
//!
//! Nor can it build a destroying handle for a ledger of its choosing:
//!
//! ```compile_fail,E0451
//! use carrick_aarch64::carrier_custody::{CarrierCustodyBrand, CarrierVmLedger, DestroyingLedger};
//! use carrick_core::mm::retirement::CarrierVmGeneration;
//! struct Brand;
//! impl CarrierCustodyBrand for Brand {
//!     type Seal = ();
//!     type Released = ();
//! }
//! let decoy = CarrierVmLedger::<Brand>::new(&());
//! let _ = DestroyingLedger { ledger: &decoy, generation: CarrierVmGeneration(1), id: core::marker::PhantomData };
//! ```
//!
//! Given the target's handle and a second one (here a decoy's), the decoy's
//! proof does not pass for the target's, whichever brand outlives the
//! other: the brands are invariant lifetimes ("lifetime may not live long
//! enough"; rustc gives this borrow error no code). A covariant brand would
//! accept the first, a contravariant one the second:
//!
//! ```compile_fail
//! use carrick_aarch64::carrier_custody::{
//!     CarrierCustodyBrand, DestroyingLedger, DestroyingTerminalized,
//! };
//! fn swap<'target, 'decoy: 'target, 'l, B: CarrierCustodyBrand>(
//!     seal: &B::Seal,
//!     _target: DestroyingLedger<'target, 'l, B>,
//!     decoy: DestroyingLedger<'decoy, 'l, B>,
//! ) -> DestroyingTerminalized<'target> {
//!     decoy.lock(seal).unwrap().terminalized()
//! }
//! ```
//!
//! ```compile_fail
//! use carrick_aarch64::carrier_custody::{
//!     CarrierCustodyBrand, DestroyingLedger, DestroyingTerminalized,
//! };
//! fn swap<'target: 'decoy, 'decoy, 'l, B: CarrierCustodyBrand>(
//!     seal: &B::Seal,
//!     _target: DestroyingLedger<'target, 'l, B>,
//!     decoy: DestroyingLedger<'decoy, 'l, B>,
//! ) -> DestroyingTerminalized<'target> {
//!     decoy.lock(seal).unwrap().terminalized()
//! }
//! ```
//!
//! A proof cannot be kept past its destroy round to replay later:
//!
//! ```compile_fail
//! use carrick_aarch64::carrier_custody::{
//!     CarrierCustodyBrand, DestroyingLedger, DestroyingTerminalized,
//! };
//! fn stash<'id, B: CarrierCustodyBrand>(
//!     seal: &B::Seal,
//!     destroying: DestroyingLedger<'id, '_, B>,
//!     slot: &mut Option<DestroyingTerminalized<'static>>,
//! ) {
//!     *slot = Some(destroying.lock(seal).unwrap().terminalized());
//! }
//! ```

use carrick_core::mm::retirement::{
    self, CarrierLogicalOwner, CarrierStage2BackendError, CarrierStage2PinError,
    CarrierStage2Record, CarrierStage2RecordError, CarrierStage2RecordId,
    CarrierStage2RecordIdentity, CarrierStage2RecordSnapshot, CarrierStage2RecordSpec,
    CarrierStage2RetireOutcome, CarrierVmGeneration, RecordPin, RecordPinRelease, RecordPinVenue,
};

use carrick_guest_arch::FrameGpa;
use carrick_hal::fork_stock::frame_venue::ForkFrameVenue;

use crate::stage2::Stage2Status;

/// A carrier's custody owner key. The carrier keeps the implementing type
/// and its [`Self::Seal`] crate-private; every sealed ledger operation and
/// every [`CarrierVmHandle`] method demands the seal.
/// A carrier cannot replace the ledger's leak report with a panicking hook:
///
/// ```compile_fail,E0407
/// use carrick_aarch64::carrier_custody::CarrierCustodyBrand;
/// struct Brand;
/// impl CarrierCustodyBrand for Brand {
///     type Seal = ();
///     type Released = ();
///     fn parked_release_leaked() {}
/// }
/// ```
pub trait CarrierCustodyBrand {
    /// The carrier-held authority to build, advance and edit custody.
    type Seal;
    /// The carrier custody a destroyed generation retires
    /// ([`CarrierVmHandle::release_destroyed`]). It is dropped only after
    /// the carrier's physical proof; a refused destroy commit parks it in
    /// the ledger being destroyed until a retried [`commit_destroy`].
    type Released;
}

/// A refused VM lifecycle transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CarrierVmCustodyError {
    /// The ledger is in a state the transition does not start from.
    LifecycleConflict,
    /// The ledger names a different generation than the caller's.
    StaleGeneration,
    /// No generation number is left.
    GenerationExhausted,
    /// The carrier could not prove its physical grants settled; the exact
    /// Destroying generation and the carrier's released custody are
    /// retained, and [`commit_destroy`] retries.
    UnsettledPhysicalGrants,
    /// A record of the Destroying generation is not terminalized; the exact
    /// Destroying generation and the carrier's released custody are
    /// retained, and [`commit_destroy`] retries.
    UnterminalizedRecord,
    /// The ledger holds the released custody of a destroy that has not
    /// committed: the generation cannot return to Live.
    ReleasedCustodyParked,
    /// Another caller owns the release of this generation.
    DestroyInFlight,
}

/// The carrier VM's lifecycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CarrierVmLifecycle {
    /// No VM exists.
    Vacant,
    /// A VM of this generation is being created and set up.
    Creating(CarrierVmGeneration),
    /// A VM of this generation runs guests.
    Live(CarrierVmGeneration),
    /// A VM of this generation is being destroyed.
    Destroying(CarrierVmGeneration),
}

#[derive(Debug)]
struct CarrierVmLedgerState {
    next_generation: u64,
    lifecycle: CarrierVmLifecycle,
    next_stage2_record_id: u64,
    next_logical_owner_id: u64,
    next_logical_owner_generation: u64,
    stage2_records: std::collections::BTreeMap<CarrierStage2RecordId, CarrierStage2Record>,
    /// One physical index over every record, independent of the authority
    /// that owns its lifetime. Rebind may briefly retain predecessor IDs.
    stage2_extent_index:
        std::collections::BTreeMap<(u64, u64), std::collections::BTreeSet<CarrierStage2RecordId>>,
}

impl CarrierVmLedgerState {
    fn index_record(&mut self, id: CarrierStage2RecordId, ipa: u64, len: usize) {
        self.stage2_extent_index
            .entry((ipa, len as u64))
            .or_default()
            .insert(id);
    }

    fn remove_record(&mut self, id: CarrierStage2RecordId) -> Option<CarrierStage2Record> {
        let removed = self.stage2_records.remove(&id);
        if let Some(record) = &removed {
            let key = (record.snapshot.ipa, record.snapshot.len as u64);
            if let Some(ids) = self.stage2_extent_index.get_mut(&key) {
                ids.remove(&id);
                if ids.is_empty() {
                    self.stage2_extent_index.remove(&key);
                }
            }
        }
        removed
    }

    fn terminalize_generation(&mut self, generation: CarrierVmGeneration) {
        for record in self
            .stage2_records
            .values_mut()
            .filter(|record| record.snapshot.vm_generation == generation)
        {
            retirement::terminalize_record(record);
        }
    }

    fn register_stage2_record(
        &mut self,
        spec: CarrierStage2RecordSpec,
    ) -> Result<CarrierStage2RecordIdentity, CarrierStage2RecordError> {
        if spec.len == 0 || (spec.mapped && spec.host_addr == 0) {
            return Err(CarrierStage2RecordError::InvalidExtent);
        }
        match self.lifecycle {
            CarrierVmLifecycle::Creating(generation) | CarrierVmLifecycle::Live(generation)
                if generation == spec.vm_generation => {}
            CarrierVmLifecycle::Creating(_) | CarrierVmLifecycle::Live(_) => {
                return Err(CarrierStage2RecordError::VmGenerationMismatch);
            }
            CarrierVmLifecycle::Vacant | CarrierVmLifecycle::Destroying(_) => {
                return Err(CarrierStage2RecordError::NoLiveVm);
            }
        }
        let next_id = self
            .next_stage2_record_id
            .checked_add(1)
            .ok_or(CarrierStage2RecordError::RecordIdExhausted)?;
        let record_id = CarrierStage2RecordId(self.next_stage2_record_id);
        self.next_stage2_record_id = next_id;
        let identity = CarrierStage2RecordIdentity {
            record_id,
            vm_generation: spec.vm_generation,
            logical_owner: spec.logical_owner,
        };
        self.stage2_records.insert(
            record_id,
            CarrierStage2Record {
                snapshot: CarrierStage2RecordSnapshot {
                    record_id,
                    vm_generation: spec.vm_generation,
                    ipa: spec.ipa,
                    len: spec.len,
                    host_addr: spec.host_addr,
                    mapped: spec.mapped,
                    backend_map_installed: spec.backend_map_installed,
                    release_ipa: spec.release_ipa,
                    perms: spec.perms,
                    logical_owner: spec.logical_owner,
                    pin_count: 0,
                    retirement_requested: false,
                    retry_eligible: false,
                    retry_pending: None,
                    terminalized_by_vm_destroy: false,
                    superseded_by_rebind: false,
                    release_in_flight: false,
                    release_retry_pending: false,
                },
                unmap_in_flight: false,
            },
        );
        self.index_record(record_id, spec.ipa, spec.len);
        Ok(identity)
    }
}

/// A refused [`CarrierVmLedger::publish_stage2_record_using`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stage2PublishError {
    /// The record was refused before any backend map ran.
    Admission(CarrierStage2RecordError),
    /// The backend map failed; the unpublished record was removed.
    Map(Stage2Status),
}

/// One carrier VM slot's lifecycle and stage-2 record custody, branded with
/// its carrier's [`CarrierCustodyBrand`].
///
/// The state is intentionally neither static nor process-global. A failed
/// backend destroy is represented by `abort_destroy`, which restores custody
/// of the exact generation; a successful destroy must be committed before a
/// later generation can begin creation.
pub struct CarrierVmLedger<B: CarrierCustodyBrand> {
    state: parking_lot::Mutex<CarrierVmLedgerState>,
    /// The carrier's released custody of a Destroying generation whose
    /// commit was refused after the release: it outlives the physical
    /// proof, and only the release owner of that generation takes it back.
    /// Lock order: `state`, then `release`.
    release: parking_lot::Mutex<ReleaseSlot<B::Released>>,
    release_changed: parking_lot::Condvar,
    #[cfg(test)]
    waiter_registered: parking_lot::Condvar,
    #[cfg(test)]
    waiter_resume_hold: parking_lot::Mutex<Option<std::sync::Arc<std::sync::Barrier>>>,
    #[cfg(test)]
    before_enrol_hold: parking_lot::Mutex<Option<std::sync::Arc<std::sync::Barrier>>>,
    #[cfg(test)]
    before_claim_hold: parking_lot::Mutex<Option<std::sync::Arc<std::sync::Barrier>>>,
    #[cfg(test)]
    claim_conflict_hold: parking_lot::Mutex<Option<std::sync::Arc<std::sync::Barrier>>>,
    brand: core::marker::PhantomData<fn() -> B>,
}

/// Released custody parked in the ledger it was released from.
struct ParkedRelease<R> {
    generation: CarrierVmGeneration,
    released: R,
}

/// The release has one owner even while its value is temporarily outside the
/// ledger lock. `Releasing` cannot be mistaken for a never-started release.
enum ReleasePhase<R> {
    Never,
    ReadyToRelease(CarrierVmGeneration),
    RawDestroyInFlight(CarrierVmGeneration),
    Releasing(CarrierVmGeneration),
    Parked(ParkedRelease<R>),
}

struct ReleaseSlot<R> {
    phase: ReleasePhase<R>,
    epoch: u64,
    #[cfg(test)]
    waiters: usize,
}

/// The only authority allowed to finish or park an in-flight release.
struct ReleaseOwner<'a, B: CarrierCustodyBrand> {
    ledger: &'a CarrierVmLedger<B>,
    generation: CarrierVmGeneration,
    released: Option<B::Released>,
    completed: bool,
}

impl<B: CarrierCustodyBrand> Drop for ReleaseOwner<'_, B> {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        let mut slot = self.ledger.release.lock();
        debug_assert!(matches!(slot.phase, ReleasePhase::Releasing(g) if g == self.generation));
        slot.phase = match self.released.take() {
            Some(released) => ReleasePhase::Parked(ParkedRelease {
                generation: self.generation,
                released,
            }),
            None if self.completed => ReleasePhase::Never,
            None => ReleasePhase::ReadyToRelease(self.generation),
        };
        slot.epoch = slot.epoch.wrapping_add(1);
        self.ledger.release_changed.notify_all();
    }
}

/// A ledger dropped while a refused destroy's released custody is parked
/// never frees that custody: the carrier's physical proof
/// ([`CarrierVmHandle::settle_physical_grants`]) has not succeeded, so the
/// backing it owns (HVF's fork-stock arenas) may still be reachable by the
/// destroyed VM's grants. Leaking it is safe; freeing it early is not. The
/// leak is reported by the fixed `carrier-custody-leak` probe.
impl<B: CarrierCustodyBrand> Drop for CarrierVmLedger<B> {
    fn drop(&mut self) {
        if let ReleasePhase::Parked(ParkedRelease {
            generation,
            released,
        }) = core::mem::replace(&mut self.release.get_mut().phase, ReleasePhase::Never)
        {
            core::mem::forget(released);
            carrick_observability::probes::carrier_custody_leak(generation.0);
        }
    }
}

impl<B: CarrierCustodyBrand> core::fmt::Debug for CarrierVmLedger<B> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CarrierVmLedger")
            .field("state", &self.state)
            .field("release", &self.release.lock().epoch)
            .finish()
    }
}

/// The ledger's lock, held only by its seal holder: reads and the edits a
/// carrier makes while it holds its own custody around the ledger's.
pub struct CarrierVmLedgerGuard<'a, B: CarrierCustodyBrand> {
    state: parking_lot::MutexGuard<'a, CarrierVmLedgerState>,
    brand: core::marker::PhantomData<fn() -> B>,
}

/// An invariant lifetime brand: `'id` can be neither shortened nor
/// lengthened, so two brands unify only when they are the same.
type IdBrand<'id> = core::marker::PhantomData<fn(&'id ()) -> &'id ()>;

/// The one ledger a [`commit_destroy`] destroys, at its exact Destroying
/// generation, branded with that destroy round's fresh `'id`. Only
/// [`commit_destroy`] builds one, and only [`Self::lock`] on it mints the
/// round's [`DestroyingTerminalized<'id>`] proof.
#[must_use]
pub struct DestroyingLedger<'id, 'l, B: CarrierCustodyBrand> {
    ledger: &'l CarrierVmLedger<B>,
    generation: CarrierVmGeneration,
    id: IdBrand<'id>,
}

impl<'id, 'l, B: CarrierCustodyBrand> DestroyingLedger<'id, 'l, B> {
    /// Run `release` with a handle on `ledger` branded by a fresh `'id`: the
    /// proof it returns can only come from that handle.
    fn scope<R, E>(
        ledger: &'l CarrierVmLedger<B>,
        generation: CarrierVmGeneration,
        release: impl for<'fresh> FnOnce(
            DestroyingLedger<'fresh, 'l, B>,
        ) -> Result<(R, DestroyingTerminalized<'fresh>), E>,
    ) -> Result<R, E> {
        release(DestroyingLedger {
            ledger,
            generation,
            id: core::marker::PhantomData,
        })
        .map(|(released, DestroyingTerminalized { id: _ })| released)
    }

    /// The Destroying generation this round destroys.
    pub fn generation(&self) -> CarrierVmGeneration {
        self.generation
    }

    /// Lock the ledger for the terminal release: re-check the exact
    /// Destroying generation, then terminalize every record of it. The
    /// carrier releases its generation-bound custody under this guard.
    pub fn lock(
        self,
        _seal: &B::Seal,
    ) -> Result<CarrierVmDestroyingGuard<'id, 'l, B>, CarrierVmCustodyError> {
        Ok(CarrierVmDestroyingGuard {
            guard: self.ledger.lock_destroying(self.generation)?,
            id: self.id,
        })
    }
}

/// The ledger's lock on the Destroying generation of one destroy round, with
/// that generation's records terminalized.
pub struct CarrierVmDestroyingGuard<'id, 'l, B: CarrierCustodyBrand> {
    guard: CarrierVmLedgerGuard<'l, B>,
    id: IdBrand<'id>,
}

impl<'id, 'l, B: CarrierCustodyBrand> CarrierVmDestroyingGuard<'id, 'l, B> {
    /// The proof that this lock terminalized its round's generation.
    pub fn terminalized(&self) -> DestroyingTerminalized<'id> {
        DestroyingTerminalized { id: self.id }
    }
}

impl<'l, B: CarrierCustodyBrand> core::ops::Deref for CarrierVmDestroyingGuard<'_, 'l, B> {
    type Target = CarrierVmLedgerGuard<'l, B>;

    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl<B: CarrierCustodyBrand> core::ops::DerefMut for CarrierVmDestroyingGuard<'_, '_, B> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

/// Proof that the [`DestroyingLedger`] of destroy round `'id` was locked:
/// the round's exact Destroying generation was checked and its records
/// terminalized. Only [`CarrierVmDestroyingGuard::terminalized`] mints one,
/// and its brand ties it to the ledger [`commit_destroy`] destroys, so a
/// [`CarrierVmHandle::release_destroyed`] can neither skip the lock nor hand
/// in a proof from another ledger or another round:
///
/// ```compile_fail,E0451
/// use carrick_aarch64::carrier_custody::DestroyingTerminalized;
/// let _: DestroyingTerminalized<'static> =
///     DestroyingTerminalized { id: core::marker::PhantomData };
/// ```
#[must_use]
pub struct DestroyingTerminalized<'id> {
    id: IdBrand<'id>,
}

impl core::fmt::Debug for DestroyingTerminalized<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DestroyingTerminalized")
    }
}

impl<B: CarrierCustodyBrand> CarrierVmLedgerGuard<'_, B> {
    /// The lifecycle at this lock.
    pub fn lifecycle(&self) -> CarrierVmLifecycle {
        self.state.lifecycle
    }

    /// The exact record `id`, if the ledger holds it.
    pub fn record(&self, id: CarrierStage2RecordId) -> Option<&CarrierStage2Record> {
        self.state.stage2_records.get(&id)
    }

    /// Edit the exact record `id` under the carrier's seal.
    pub fn record_mut(&mut self, id: CarrierStage2RecordId) -> Option<&mut CarrierStage2Record> {
        self.state.stage2_records.get_mut(&id)
    }

    /// Remove the exact record `id` and its extent index entry.
    pub fn remove_record(&mut self, id: CarrierStage2RecordId) -> Option<CarrierStage2Record> {
        self.state.remove_record(id)
    }

    /// Force the lifecycle, for a carrier's own fault-injection tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn set_lifecycle_for_test(&mut self, lifecycle: CarrierVmLifecycle) {
        self.state.lifecycle = lifecycle;
    }
}

impl<B: CarrierCustodyBrand> CarrierVmLedger<B> {
    /// A Vacant ledger whose first generation is 1.
    pub fn new(_seal: &B::Seal) -> Self {
        Self {
            state: parking_lot::Mutex::new(CarrierVmLedgerState {
                next_generation: 1,
                lifecycle: CarrierVmLifecycle::Vacant,
                next_stage2_record_id: 1,
                next_logical_owner_id: 1,
                next_logical_owner_generation: 1,
                stage2_records: std::collections::BTreeMap::new(),
                stage2_extent_index: std::collections::BTreeMap::new(),
            }),
            release: parking_lot::Mutex::new(ReleaseSlot {
                phase: ReleasePhase::Never,
                epoch: 0,
                #[cfg(test)]
                waiters: 0,
            }),
            release_changed: parking_lot::Condvar::new(),
            #[cfg(test)]
            waiter_registered: parking_lot::Condvar::new(),
            #[cfg(test)]
            waiter_resume_hold: parking_lot::Mutex::new(None),
            #[cfg(test)]
            before_enrol_hold: parking_lot::Mutex::new(None),
            #[cfg(test)]
            before_claim_hold: parking_lot::Mutex::new(None),
            #[cfg(test)]
            claim_conflict_hold: parking_lot::Mutex::new(None),
            brand: core::marker::PhantomData,
        }
    }

    /// A ledger already Live at generation 1, for a carrier's unit fixtures.
    #[cfg(any(test, feature = "test-support"))]
    pub fn new_live_fixture(seal: &B::Seal) -> Self {
        let ledger = Self::new(seal);
        {
            let mut state = ledger.state.lock();
            state.next_generation = 2;
            state.lifecycle = CarrierVmLifecycle::Live(CarrierVmGeneration(1));
        }
        ledger
    }

    /// Take the ledger's lock under the carrier's seal.
    pub fn lock(&self, _seal: &B::Seal) -> CarrierVmLedgerGuard<'_, B> {
        CarrierVmLedgerGuard {
            state: self.state.lock(),
            brand: core::marker::PhantomData,
        }
    }

    /// `Vacant → Creating(next)`.
    pub fn begin_create(
        &self,
        _seal: &B::Seal,
    ) -> Result<CarrierVmGeneration, CarrierVmCustodyError> {
        let mut state = self.state.lock();
        if state.lifecycle != CarrierVmLifecycle::Vacant {
            return Err(CarrierVmCustodyError::LifecycleConflict);
        }
        let next_generation = state
            .next_generation
            .checked_add(1)
            .ok_or(CarrierVmCustodyError::GenerationExhausted)?;
        let generation = CarrierVmGeneration(state.next_generation);
        state.next_generation = next_generation;
        state.lifecycle = CarrierVmLifecycle::Creating(generation);
        Ok(generation)
    }

    /// `Creating(generation) → Live(generation)`. `on_live` runs under the
    /// ledger lock, before the generation is published.
    pub fn commit_create(
        &self,
        _seal: &B::Seal,
        generation: CarrierVmGeneration,
        on_live: impl FnOnce(),
    ) -> Result<(), CarrierVmCustodyError> {
        let mut state = self.state.lock();
        match state.lifecycle {
            CarrierVmLifecycle::Creating(current) if current == generation => {
                on_live();
                state.lifecycle = CarrierVmLifecycle::Live(generation);
                Ok(())
            }
            CarrierVmLifecycle::Creating(_) | CarrierVmLifecycle::Live(_) => {
                Err(CarrierVmCustodyError::StaleGeneration)
            }
            CarrierVmLifecycle::Vacant | CarrierVmLifecycle::Destroying(_) => {
                Err(CarrierVmCustodyError::LifecycleConflict)
            }
        }
    }

    /// `Creating(generation) → Vacant`, for a create that never produced a VM.
    pub fn abort_create(
        &self,
        _seal: &B::Seal,
        generation: CarrierVmGeneration,
    ) -> Result<(), CarrierVmCustodyError> {
        let mut state = self.state.lock();
        match state.lifecycle {
            CarrierVmLifecycle::Creating(current) if current == generation => {
                state.lifecycle = CarrierVmLifecycle::Vacant;
                Ok(())
            }
            CarrierVmLifecycle::Creating(_) | CarrierVmLifecycle::Live(_) => {
                Err(CarrierVmCustodyError::StaleGeneration)
            }
            CarrierVmLifecycle::Vacant | CarrierVmLifecycle::Destroying(_) => {
                Err(CarrierVmCustodyError::LifecycleConflict)
            }
        }
    }

    /// `Creating(generation) → Vacant` after the raw VM of that generation
    /// was destroyed: every record of the generation is terminalized.
    pub fn abort_created_vm_after_raw_destroy(
        &self,
        _seal: &B::Seal,
        generation: CarrierVmGeneration,
    ) -> Result<(), CarrierVmCustodyError> {
        let mut state = self.state.lock();
        match state.lifecycle {
            CarrierVmLifecycle::Creating(current) if current == generation => {
                state.terminalize_generation(generation);
                state.lifecycle = CarrierVmLifecycle::Vacant;
                Ok(())
            }
            CarrierVmLifecycle::Creating(_) | CarrierVmLifecycle::Live(_) => {
                Err(CarrierVmCustodyError::StaleGeneration)
            }
            CarrierVmLifecycle::Vacant | CarrierVmLifecycle::Destroying(_) => {
                Err(CarrierVmCustodyError::LifecycleConflict)
            }
        }
    }

    /// `Live(generation) → Destroying(generation)`.
    pub fn begin_destroy(
        &self,
        _seal: &B::Seal,
        generation: CarrierVmGeneration,
    ) -> Result<(), CarrierVmCustodyError> {
        let mut state = self.state.lock();
        match state.lifecycle {
            CarrierVmLifecycle::Live(current) if current == generation => {
                state.lifecycle = CarrierVmLifecycle::Destroying(generation);
                Ok(())
            }
            CarrierVmLifecycle::Live(_) => Err(CarrierVmCustodyError::StaleGeneration),
            CarrierVmLifecycle::Vacant
            | CarrierVmLifecycle::Creating(_)
            | CarrierVmLifecycle::Destroying(_) => Err(CarrierVmCustodyError::LifecycleConflict),
        }
    }

    /// `Destroying(generation) → Live(generation)`: the backend destroy
    /// failed, so the exact VM is still live. Refused once the carrier's
    /// custody of the generation was released into the ledger.
    pub fn abort_destroy(
        &self,
        _seal: &B::Seal,
        generation: CarrierVmGeneration,
    ) -> Result<(), CarrierVmCustodyError> {
        let mut state = self.state.lock();
        match state.lifecycle {
            CarrierVmLifecycle::Destroying(current) if current == generation => {
                let mut slot = self.release.lock();
                match slot.phase {
                    ReleasePhase::Never => {}
                    ReleasePhase::RawDestroyInFlight(_) => {
                        return Err(CarrierVmCustodyError::DestroyInFlight);
                    }
                    ReleasePhase::Parked(_)
                    | ReleasePhase::Releasing(_)
                    | ReleasePhase::ReadyToRelease(_) => {
                        return Err(CarrierVmCustodyError::ReleasedCustodyParked);
                    }
                }
                state.lifecycle = CarrierVmLifecycle::Live(generation);
                slot.phase = ReleasePhase::Never;
                slot.epoch = slot.epoch.wrapping_add(1);
                self.release_changed.notify_all();
                Ok(())
            }
            CarrierVmLifecycle::Destroying(_) | CarrierVmLifecycle::Live(_) => {
                Err(CarrierVmCustodyError::StaleGeneration)
            }
            CarrierVmLifecycle::Vacant | CarrierVmLifecycle::Creating(_) => {
                Err(CarrierVmCustodyError::LifecycleConflict)
            }
        }
    }

    fn destroying_check(
        lifecycle: CarrierVmLifecycle,
        generation: CarrierVmGeneration,
    ) -> Result<(), CarrierVmCustodyError> {
        match lifecycle {
            CarrierVmLifecycle::Destroying(current) if current == generation => Ok(()),
            CarrierVmLifecycle::Destroying(_) | CarrierVmLifecycle::Live(_) => {
                Err(CarrierVmCustodyError::StaleGeneration)
            }
            CarrierVmLifecycle::Vacant | CarrierVmLifecycle::Creating(_) => {
                Err(CarrierVmCustodyError::LifecycleConflict)
            }
        }
    }

    /// Lock the ledger for the terminal release of `Destroying(generation)`:
    /// check the exact generation, then terminalize every record of it.
    /// Reached only through [`DestroyingLedger::lock`].
    fn lock_destroying(
        &self,
        generation: CarrierVmGeneration,
    ) -> Result<CarrierVmLedgerGuard<'_, B>, CarrierVmCustodyError> {
        let mut state = self.state.lock();
        Self::destroying_check(state.lifecycle, generation)?;
        state.terminalize_generation(generation);
        Ok(CarrierVmLedgerGuard {
            state,
            brand: core::marker::PhantomData,
        })
    }

    /// Claim the one release owner for this generation. The owner retains a
    /// parked value on refusal and prevents another commit from releasing it.
    fn claim_release(
        &self,
        generation: CarrierVmGeneration,
    ) -> Result<ReleaseOwner<'_, B>, CarrierVmCustodyError> {
        let mut state = self.state.lock();
        Self::destroying_check(state.lifecycle, generation)?;
        let mut slot = self.release.lock();
        let released = match &slot.phase {
            ReleasePhase::Never => None,
            ReleasePhase::ReadyToRelease(current) if *current == generation => None,
            ReleasePhase::ReadyToRelease(_) => {
                return Err(CarrierVmCustodyError::StaleGeneration);
            }
            ReleasePhase::RawDestroyInFlight(_) | ReleasePhase::Releasing(_) => {
                return Err(CarrierVmCustodyError::DestroyInFlight);
            }
            ReleasePhase::Parked(held) if held.generation == generation => {
                state.terminalize_generation(generation);
                match core::mem::replace(&mut slot.phase, ReleasePhase::Never) {
                    ReleasePhase::Parked(held) => Some(held.released),
                    _ => unreachable!(),
                }
            }
            ReleasePhase::Parked(_) => return Err(CarrierVmCustodyError::StaleGeneration),
        };
        slot.phase = ReleasePhase::Releasing(generation);
        Ok(ReleaseOwner {
            ledger: self,
            generation,
            released,
            completed: false,
        })
    }

    fn raw_destroy_finished(&self, generation: CarrierVmGeneration) -> ReleaseOwner<'_, B> {
        let mut slot = self.release.lock();
        debug_assert!(matches!(slot.phase, ReleasePhase::RawDestroyInFlight(g) if g == generation));
        slot.phase = ReleasePhase::Releasing(generation);
        slot.epoch = slot.epoch.wrapping_add(1);
        self.release_changed.notify_all();
        ReleaseOwner {
            ledger: self,
            generation,
            released: None,
            completed: false,
        }
    }

    /// Only the production caller that ran raw destroy may roll that attempt
    /// back after a backend refusal. A public abort cannot claim RawInFlight.
    fn abort_raw_destroy(&self, generation: CarrierVmGeneration) {
        let mut state = self.state.lock();
        let mut slot = self.release.lock();
        debug_assert!(
            matches!(state.lifecycle, CarrierVmLifecycle::Destroying(g) if g == generation)
        );
        debug_assert!(matches!(slot.phase, ReleasePhase::RawDestroyInFlight(g) if g == generation));
        state.lifecycle = CarrierVmLifecycle::Live(generation);
        slot.phase = ReleasePhase::Never;
        slot.epoch = slot.epoch.wrapping_add(1);
        self.release_changed.notify_all();
    }

    /// Enrol on the release edge, then probe its epoch once under the wait
    /// lock. A completed release cannot be missed between entry and enrolment.
    fn await_release_edge(&self, observed: u64) {
        let mut slot = self.release.lock();
        if slot.epoch == observed {
            #[cfg(test)]
            {
                slot.waiters += 1;
                self.waiter_registered.notify_all();
            }
            self.release_changed
                .wait_while(&mut slot, |slot| slot.epoch == observed);
            #[cfg(test)]
            {
                slot.waiters -= 1;
                drop(slot);
                let hold = self.waiter_resume_hold.lock().take();
                if let Some(hold) = hold {
                    hold.wait();
                    hold.wait();
                }
            }
        }
    }

    #[cfg(test)]
    fn pause_before_enrolment(&self) {
        let hold = self.before_enrol_hold.lock().take();
        if let Some(hold) = hold {
            hold.wait();
            hold.wait();
        }
    }

    #[cfg(test)]
    fn wait_for_registered_waiter(&self) {
        let mut slot = self.release.lock();
        self.waiter_registered
            .wait_while(&mut slot, |slot| slot.waiters == 0);
    }

    /// Whether the released custody of a refused destroy commit is parked.
    pub fn has_parked_release(&self) -> bool {
        let slot = self.release.lock();
        matches!(slot.phase, ReleasePhase::Parked(_))
    }

    /// The one entry of a Live-target destroy. A retry keeps its first
    /// observed generation, so a successor cannot be mistaken for its VM.
    /// `Live` begins raw destruction; `Destroying` with retained custody
    /// retries the release; `Vacant` means that generation is done.
    fn enter_live_destroy(
        &self,
        expected: Option<CarrierVmGeneration>,
    ) -> Result<LiveDestroyEntry, CarrierVmDestroyError> {
        let mut state = self.state.lock();
        if let Some(expected) = expected {
            let current = match state.lifecycle {
                CarrierVmLifecycle::Live(generation)
                | CarrierVmLifecycle::Destroying(generation) => Some(generation),
                CarrierVmLifecycle::Creating(_) | CarrierVmLifecycle::Vacant => None,
            };
            if current != Some(expected) {
                return Ok(LiveDestroyEntry::Vacant);
            }
        }
        match state.lifecycle {
            CarrierVmLifecycle::Live(generation) => {
                state.lifecycle = CarrierVmLifecycle::Destroying(generation);
                self.release.lock().phase = ReleasePhase::RawDestroyInFlight(generation);
                Ok(LiveDestroyEntry::Begin(generation))
            }
            CarrierVmLifecycle::Destroying(generation) => {
                let slot = self.release.lock();
                match &slot.phase {
                    ReleasePhase::Parked(held) if held.generation == generation => {
                        Ok(LiveDestroyEntry::RetryRelease(generation))
                    }
                    ReleasePhase::ReadyToRelease(current) if *current == generation => {
                        Ok(LiveDestroyEntry::RetryRelease(generation))
                    }
                    ReleasePhase::ReadyToRelease(_) => Err(CarrierVmDestroyError::Transition {
                        transition: "resume_release",
                        error: CarrierVmCustodyError::StaleGeneration,
                    }),
                    ReleasePhase::Parked(_) => Err(CarrierVmDestroyError::Transition {
                        transition: "resume_parked",
                        error: CarrierVmCustodyError::StaleGeneration,
                    }),
                    ReleasePhase::Never
                    | ReleasePhase::RawDestroyInFlight(_)
                    | ReleasePhase::Releasing(_) => {
                        Ok(LiveDestroyEntry::ReleasePending(generation, slot.epoch))
                    }
                }
            }
            CarrierVmLifecycle::Vacant => Ok(LiveDestroyEntry::Vacant),
            CarrierVmLifecycle::Creating(_) => Err(CarrierVmDestroyError::NoLiveGeneration),
        }
    }

    /// The Live generation, if any.
    pub fn live_generation(&self) -> Option<CarrierVmGeneration> {
        match self.state.lock().lifecycle {
            CarrierVmLifecycle::Live(generation) => Some(generation),
            CarrierVmLifecycle::Vacant
            | CarrierVmLifecycle::Creating(_)
            | CarrierVmLifecycle::Destroying(_) => None,
        }
    }

    /// The generation setup may register records into: Creating or Live.
    pub fn setup_generation(&self) -> Option<CarrierVmGeneration> {
        match self.state.lock().lifecycle {
            CarrierVmLifecycle::Creating(generation) | CarrierVmLifecycle::Live(generation) => {
                Some(generation)
            }
            CarrierVmLifecycle::Vacant | CarrierVmLifecycle::Destroying(_) => None,
        }
    }

    /// The Creating generation, if any.
    pub fn creating_generation(&self) -> Option<CarrierVmGeneration> {
        match self.state.lock().lifecycle {
            CarrierVmLifecycle::Creating(generation) => Some(generation),
            CarrierVmLifecycle::Vacant
            | CarrierVmLifecycle::Live(_)
            | CarrierVmLifecycle::Destroying(_) => None,
        }
    }

    /// Every record's exact identity.
    pub fn stage2_record_identities(&self) -> Vec<CarrierStage2RecordIdentity> {
        self.state
            .lock()
            .stage2_records
            .iter()
            .map(|(&record_id, record)| CarrierStage2RecordIdentity {
                record_id,
                vm_generation: record.snapshot.vm_generation,
                logical_owner: record.snapshot.logical_owner,
            })
            .collect()
    }

    /// Mint the next logical owner of stage-2 records.
    pub fn allocate_logical_owner(
        &self,
        _seal: &B::Seal,
    ) -> Result<CarrierLogicalOwner, CarrierStage2RecordError> {
        let mut state = self.state.lock();
        let next_id = state
            .next_logical_owner_id
            .checked_add(1)
            .ok_or(CarrierStage2RecordError::RecordIdExhausted)?;
        let next_generation = state
            .next_logical_owner_generation
            .checked_add(1)
            .ok_or(CarrierStage2RecordError::RecordIdExhausted)?;
        let owner = CarrierLogicalOwner {
            id: state.next_logical_owner_id,
            generation: state.next_logical_owner_generation,
        };
        state.next_logical_owner_id = next_id;
        state.next_logical_owner_generation = next_generation;
        Ok(owner)
    }

    /// Remove an exact, unpinned, unmapped (or VM-destroy-terminalized) record.
    pub fn remove_terminal_stage2_record(
        &self,
        _seal: &B::Seal,
        identity: CarrierStage2RecordIdentity,
    ) -> Option<CarrierStage2RecordSnapshot> {
        let mut state = self.state.lock();
        let record = state.stage2_records.get(&identity.record_id)?;
        if retirement::record_identity_mismatch(record, identity).is_some()
            || record.snapshot.pin_count != 0
            || (record.snapshot.mapped && !record.snapshot.terminalized_by_vm_destroy)
        {
            return None;
        }
        state
            .remove_record(identity.record_id)
            .map(|record| record.snapshot)
    }

    /// Claim the IPA release of a terminal record: `Ok(Some(extent))` to
    /// release, `Ok(None)` when the record needed no release and was removed.
    pub fn claim_terminal_stage2_release(
        &self,
        _seal: &B::Seal,
        identity: CarrierStage2RecordIdentity,
    ) -> Result<Option<(u64, u64)>, CarrierStage2RecordError> {
        let mut state = self.state.lock();
        let record = state
            .stage2_records
            .get_mut(&identity.record_id)
            .ok_or(CarrierStage2RecordError::RecordNotFound)?;
        if retirement::record_identity_mismatch(record, identity).is_some() {
            return Err(CarrierStage2RecordError::RecordIdentityMismatch);
        }
        if record.snapshot.pin_count != 0
            || (record.snapshot.mapped && !record.snapshot.terminalized_by_vm_destroy)
        {
            return Err(CarrierStage2RecordError::RecordNotTerminal);
        }
        if record.snapshot.release_in_flight {
            return Err(CarrierStage2RecordError::ReleaseInFlight);
        }
        if !record.snapshot.release_ipa {
            let _ = state.remove_record(identity.record_id);
            return Ok(None);
        }
        record.snapshot.release_in_flight = true;
        record.snapshot.release_retry_pending = false;
        Ok(Some((record.snapshot.ipa, record.snapshot.len as u64)))
    }

    /// Commit a claimed release: remove the record exactly once.
    pub fn commit_terminal_stage2_release(
        &self,
        _seal: &B::Seal,
        identity: CarrierStage2RecordIdentity,
    ) {
        let mut state = self.state.lock();
        let removable = state
            .stage2_records
            .get(&identity.record_id)
            .is_some_and(|record| {
                retirement::record_identity_mismatch(record, identity).is_none()
                    && record.snapshot.release_in_flight
                    && record.snapshot.release_ipa
            });
        debug_assert!(
            removable,
            "claimed terminal release identity must remain stable"
        );
        if removable {
            let _ = state.remove_record(identity.record_id);
        }
    }

    /// Abort a claimed release: the record stays for a retry.
    pub fn abort_terminal_stage2_release(
        &self,
        _seal: &B::Seal,
        identity: CarrierStage2RecordIdentity,
    ) {
        let mut state = self.state.lock();
        let Some(record) = state.stage2_records.get_mut(&identity.record_id) else {
            debug_assert!(false, "claimed terminal release record disappeared");
            return;
        };
        debug_assert!(retirement::record_identity_mismatch(record, identity).is_none());
        record.snapshot.release_in_flight = false;
        record.snapshot.release_retry_pending = true;
    }

    /// Admit a record into the Creating or Live generation it names.
    pub fn register_stage2_record(
        &self,
        _seal: &B::Seal,
        spec: CarrierStage2RecordSpec,
    ) -> Result<CarrierStage2RecordIdentity, CarrierStage2RecordError> {
        self.state.lock().register_stage2_record(spec)
    }

    /// Commit backend mapping and its exact record under one lifecycle lock.
    /// The backend callback must not re-enter custody. All fallible record
    /// admission happens before map; a failed map removes the unpublished
    /// record.
    pub fn publish_stage2_record_using(
        &self,
        _seal: &B::Seal,
        spec: CarrierStage2RecordSpec,
        map: impl FnOnce(CarrierStage2RecordIdentity) -> Stage2Status,
    ) -> Result<CarrierStage2RecordIdentity, Stage2PublishError> {
        let mut state = self.state.lock();
        let identity = state
            .register_stage2_record(spec)
            .map_err(Stage2PublishError::Admission)?;
        let rc = map(identity);
        if rc != 0 {
            let _ = state.remove_record(identity.record_id);
            return Err(Stage2PublishError::Map(rc));
        }
        Ok(identity)
    }

    /// Rebind a VM-destroy-terminalized record to the Creating or Live
    /// successor generation, keeping its logical owner and extent.
    pub fn rebind_terminal_stage2_record(
        &self,
        _seal: &B::Seal,
        old_identity: CarrierStage2RecordIdentity,
        host_addr: usize,
        perms: u64,
    ) -> Result<CarrierStage2RecordIdentity, CarrierStage2RecordError> {
        let mut state = self.state.lock();
        let live_generation = match state.lifecycle {
            CarrierVmLifecycle::Creating(generation) | CarrierVmLifecycle::Live(generation) => {
                generation
            }
            CarrierVmLifecycle::Vacant | CarrierVmLifecycle::Destroying(_) => {
                return Err(CarrierStage2RecordError::NoLiveVm);
            }
        };
        let old = state
            .stage2_records
            .get(&old_identity.record_id)
            .copied()
            .ok_or(CarrierStage2RecordError::RecordNotFound)?;
        if retirement::record_identity_mismatch(&old, old_identity).is_some() {
            return Err(CarrierStage2RecordError::RecordIdentityMismatch);
        }
        if !old.snapshot.terminalized_by_vm_destroy || old.snapshot.mapped {
            return Err(CarrierStage2RecordError::RecordNotTerminal);
        }
        if old.snapshot.release_in_flight {
            return Err(CarrierStage2RecordError::ReleaseInFlight);
        }
        if old.snapshot.vm_generation == live_generation {
            return Err(CarrierStage2RecordError::VmGenerationMismatch);
        }
        if host_addr == 0 || host_addr != old.snapshot.host_addr {
            return Err(CarrierStage2RecordError::InvalidExtent);
        }
        let next_id = state
            .next_stage2_record_id
            .checked_add(1)
            .ok_or(CarrierStage2RecordError::RecordIdExhausted)?;
        let record_id = CarrierStage2RecordId(state.next_stage2_record_id);
        state.next_stage2_record_id = next_id;
        let identity = CarrierStage2RecordIdentity {
            record_id,
            vm_generation: live_generation,
            logical_owner: old_identity.logical_owner,
        };
        state.stage2_records.insert(
            record_id,
            CarrierStage2Record {
                snapshot: CarrierStage2RecordSnapshot {
                    record_id,
                    vm_generation: live_generation,
                    ipa: old.snapshot.ipa,
                    len: old.snapshot.len,
                    host_addr,
                    mapped: true,
                    backend_map_installed: true,
                    release_ipa: old.snapshot.release_ipa,
                    perms,
                    logical_owner: old.snapshot.logical_owner,
                    pin_count: 0,
                    retirement_requested: false,
                    retry_eligible: false,
                    retry_pending: None,
                    terminalized_by_vm_destroy: false,
                    superseded_by_rebind: false,
                    release_in_flight: false,
                    release_retry_pending: false,
                },
                unmap_in_flight: false,
            },
        );
        state.index_record(record_id, old.snapshot.ipa, old.snapshot.len);
        let old = state
            .stage2_records
            .get_mut(&old_identity.record_id)
            .ok_or(CarrierStage2RecordError::RecordNotFound)?;
        old.snapshot.release_ipa = false;
        old.snapshot.superseded_by_rebind = true;
        Ok(identity)
    }

    /// The exact record's snapshot.
    pub fn stage2_record_snapshot(
        &self,
        record_id: CarrierStage2RecordId,
    ) -> Option<CarrierStage2RecordSnapshot> {
        self.state
            .lock()
            .stage2_records
            .get(&record_id)
            .map(|record| record.snapshot)
    }

    /// The newest mapped, non-terminal record whose indexed extent covers
    /// `[ipa, ipa + len)`.
    pub fn stage2_record_covering(
        &self,
        ipa: u64,
        len: usize,
    ) -> Option<CarrierStage2RecordIdentity> {
        let snapshot = covering_snapshot(&self.state.lock(), ipa, len)?;
        Some(CarrierStage2RecordIdentity {
            record_id: snapshot.record_id,
            vm_generation: snapshot.vm_generation,
            logical_owner: snapshot.logical_owner,
        })
    }

    /// Pin the exact record of the Live generation; the pin's drop reaches
    /// `venue`, which settles it through [`Self::release_stage2_pin`].
    pub fn pin_stage2_record<V: RecordPinVenue>(
        &self,
        _seal: &B::Seal,
        identity: CarrierStage2RecordIdentity,
        venue: V,
    ) -> Result<RecordPin<V>, CarrierStage2PinError> {
        let mut state = self.state.lock();
        match state.lifecycle {
            CarrierVmLifecycle::Live(generation) if generation == identity.vm_generation => {}
            CarrierVmLifecycle::Live(_) => {
                return Err(CarrierStage2PinError::VmGenerationMismatch);
            }
            CarrierVmLifecycle::Vacant
            | CarrierVmLifecycle::Creating(_)
            | CarrierVmLifecycle::Destroying(_) => {
                return Err(CarrierStage2PinError::VmNotLive);
            }
        }
        let record = state
            .stage2_records
            .get_mut(&identity.record_id)
            .ok_or(CarrierStage2PinError::NotFound)?;
        retirement::pin_record(record, identity, venue)
    }

    /// Release one pin on the exact record `identity`: the ledger half of a
    /// pin's drop. A superseded predecessor whose last pin dropped is
    /// removed here; the carrier acts on the returned verdict. `None` when
    /// the record is gone.
    pub fn release_stage2_pin(
        &self,
        _seal: &B::Seal,
        identity: CarrierStage2RecordIdentity,
    ) -> Option<RecordPinRelease> {
        let mut state = self.state.lock();
        let record = state.stage2_records.get_mut(&identity.record_id)?;
        let outcome = retirement::release_record_pin_outcome(record, identity);
        if outcome == RecordPinRelease::RemovePredecessor {
            let _ = state.remove_record(identity.record_id);
        }
        Some(outcome)
    }

    /// Request retirement of the exact record without unmapping it.
    pub fn request_stage2_record_retirement(
        &self,
        _seal: &B::Seal,
        identity: CarrierStage2RecordIdentity,
    ) -> CarrierStage2RetireOutcome {
        let mut state = self.state.lock();
        let Some(record) = state.stage2_records.get_mut(&identity.record_id) else {
            return CarrierStage2RetireOutcome::NotFound;
        };
        retirement::request_record_retirement(record, identity)
    }

    /// Retire the exact record, running the backend `unmap` outside the
    /// ledger lock when the record still holds a backend mapping.
    pub fn retire_stage2_record_using(
        &self,
        _seal: &B::Seal,
        identity: CarrierStage2RecordIdentity,
        unmap: impl FnOnce(u64, usize) -> Result<(), CarrierStage2BackendError>,
    ) -> CarrierStage2RetireOutcome {
        let (ipa, len) = {
            let mut state = self.state.lock();
            let Some(record) = state.stage2_records.get_mut(&identity.record_id) else {
                return CarrierStage2RetireOutcome::NotFound;
            };
            match retirement::prepare_record_retirement(record, identity) {
                retirement::RecordRetirement::Complete(outcome) => {
                    return outcome;
                }
                retirement::RecordRetirement::Unmap { ipa, len } => (ipa, len),
            }
        };

        let backend_result = unmap(ipa, len);
        let mut state = self.state.lock();
        let Some(record) = state.stage2_records.get_mut(&identity.record_id) else {
            return CarrierStage2RetireOutcome::NotFound;
        };
        retirement::settle_record_retirement(record, identity, backend_result)
    }

    /// Vacant admits a successor: the ledger must still be at the exact
    /// Destroying generation, and no record of it may claim a live mapping.
    fn terminal_check(
        state: &CarrierVmLedgerState,
        generation: CarrierVmGeneration,
    ) -> Result<(), CarrierVmCustodyError> {
        match state.lifecycle {
            CarrierVmLifecycle::Destroying(current) if current == generation => {
                if state.stage2_records.values().any(|record| {
                    record.snapshot.vm_generation == generation
                        && !record.snapshot.terminalized_by_vm_destroy
                }) {
                    return Err(CarrierVmCustodyError::UnterminalizedRecord);
                }
                Ok(())
            }
            _ => Err(CarrierVmCustodyError::StaleGeneration),
        }
    }

    fn finish_destroy(&self, owner: &mut ReleaseOwner<'_, B>) -> Result<(), CarrierVmCustodyError> {
        let mut state = self.state.lock();
        Self::terminal_check(&state, owner.generation)?;
        let mut slot = self.release.lock();
        debug_assert!(matches!(slot.phase, ReleasePhase::Releasing(g) if g == owner.generation));
        slot.phase = ReleasePhase::Never;
        owner.completed = true;
        state.lifecycle = CarrierVmLifecycle::Vacant;
        slot.epoch = slot.epoch.wrapping_add(1);
        self.release_changed.notify_all();
        Ok(())
    }
}

/// The snapshot of the newest mapped, non-terminal record whose indexed
/// extent covers `[ipa, ipa + len)`, read under the caller's one lock.
fn covering_snapshot(
    state: &CarrierVmLedgerState,
    ipa: u64,
    len: usize,
) -> Option<CarrierStage2RecordSnapshot> {
    let (&(base, length), ids) = state
        .stage2_extent_index
        .range(..=(ipa, u64::MAX))
        .next_back()?;
    let end = ipa.checked_add(len as u64)?;
    if end > base.checked_add(length)? {
        return None;
    }
    ids.iter().rev().find_map(|id| {
        let snapshot = state.stage2_records.get(id)?.snapshot;
        (snapshot.mapped && !snapshot.terminalized_by_vm_destroy).then_some(snapshot)
    })
}

/// A carrier brand whose records name real, retained host backing (#4102).
///
/// Only a brand that implements this lets its ledger answer the fork
/// stock's host-memory questions ([`ForkFrameVenue`]). The ledger records
/// what its carrier registers and cannot check a host address itself, so a
/// brand that merely builds a ledger (a test double, a decoy) gets no venue:
///
/// ```compile_fail,E0277
/// use carrick_aarch64::carrier_custody::{CarrierCustodyBrand, CarrierVmLedger};
/// use carrick_hal::fork_stock::frame_venue::tables_clean;
/// struct Brand;
/// struct Seal(());
/// impl CarrierCustodyBrand for Brand {
///     type Seal = Seal;
///     type Released = ();
/// }
/// let ledger = CarrierVmLedger::<Brand>::new(&Seal(()));
/// let _ = tables_clean(&ledger, &[]);
/// ```
///
/// # Safety
///
/// Every record registered or published under this brand must name, at its
/// `host_addr`, host memory valid for reads and writes of its `len` bytes
/// that backs exactly guest-physical `ipa..ipa + len`, for as long as the
/// carrier retains that mapping.
pub unsafe trait HostBackedRecords: CarrierCustodyBrand {}

impl<B: HostBackedRecords> CarrierVmLedger<B> {
    /// The retained record, wholly inside the EL1 dynamic metadata aperture,
    /// that covers `[address, address + len)`: its host base, IPA base and
    /// length. Dynamic metadata is identity-mapped, so the kernel VA is the
    /// IPA.
    pub fn retained_dynamic_metadata(
        &self,
        address: carrick_guest_arch::KernelVa,
        len: usize,
    ) -> Option<(core::ptr::NonNull<u8>, u64, usize)> {
        use carrick_el1_abi::{EL1_DYNAMIC_METADATA_BASE, EL1_DYNAMIC_METADATA_SIZE};
        let snapshot = covering_snapshot(&self.state.lock(), address.raw(), len)?;
        if snapshot.ipa < EL1_DYNAMIC_METADATA_BASE
            || snapshot.ipa.checked_add(snapshot.len as u64)?
                > EL1_DYNAMIC_METADATA_BASE + EL1_DYNAMIC_METADATA_SIZE
        {
            return None;
        }
        let host = core::ptr::NonNull::new(snapshot.host_addr as *mut u8)?;
        Some((host, snapshot.ipa, snapshot.len))
    }
}

// SAFETY: `HostBackedRecords` promises every mapped record's host span backs
// exactly its IPA range while the carrier retains it. `frame_host` answers
// only a span one such record covers, and `lifecycle_window` only a whole
// record inside the dynamic metadata aperture.
unsafe impl<B: HostBackedRecords> ForkFrameVenue for CarrierVmLedger<B> {
    fn frame_host(&self, frame: FrameGpa, len: usize) -> Option<core::ptr::NonNull<u8>> {
        let address = frame.raw();
        let snapshot = covering_snapshot(&self.state.lock(), address, len)?;
        let offset = usize::try_from(address.checked_sub(snapshot.ipa)?).ok()?;
        core::ptr::NonNull::new(snapshot.host_addr.checked_add(offset)? as *mut u8)
    }

    fn lifecycle_window(
        &self,
        life: carrick_el1_abi::ForkLifecycleLoan,
    ) -> Option<carrick_hal::fork_stock::LifecycleWindow> {
        if carrick_el1_abi::ForkLifecycleLoan::new(life.page, life.controls)? != life {
            return None;
        }
        let (host, base, len) = self.retained_dynamic_metadata(
            life.page,
            core::mem::size_of::<carrick_el1_abi::ThreadLifecyclePage>(),
        )?;
        // SAFETY: `HostBackedRecords` licenses the record's whole host span,
        // which backs the identity-mapped kernel VAs `base..base + len`.
        Some(unsafe { carrick_hal::fork_stock::LifecycleWindow::new(host, base, len as u64) })
    }
}

/// The carrier could not prove a destroyed VM's physical grants settled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnsettledPhysicalGrants;

/// A carrier's hardware VM handle, as the custody protocol sees it.
///
/// The applevisor (or KVM, or soft) handle stays in the carrier. The neutral
/// protocol ([`destroy_vm_with_custody`], [`commit_destroy`]) drives it only
/// through this trait. Every method takes the brand's seal, so only the
/// carrier itself can drive its handle. A carrier keeps its
/// [`Self::Brand`] and seal crate-private, so another crate can implement
/// the trait only for a brand of its own, never as that carrier.
pub trait CarrierVmHandle {
    /// The carrier's custody owner key. Its
    /// [`CarrierCustodyBrand::Released`] is the custody a destroyed
    /// generation retires, dropped only after the carrier's physical proof
    /// ([`Self::settle_physical_grants`]).
    type Brand: CarrierCustodyBrand;

    /// This VM slot's ledger.
    fn ledger(
        &self,
        seal: &<Self::Brand as CarrierCustodyBrand>::Seal,
    ) -> &CarrierVmLedger<Self::Brand>;

    /// Destroy the hardware VM (`hv_vm_destroy`, `close(vm_fd)`, ...). A
    /// non-success status leaves the exact VM live.
    fn destroy_vm(&self, seal: &<Self::Brand as CarrierCustodyBrand>::Seal) -> Stage2Status;

    /// A Live destroy has begun (`Live → Destroying`). Observability only.
    fn destroy_begun(&self, seal: &<Self::Brand as CarrierCustodyBrand>::Seal);

    /// Join every physical callback that may still reach the destroyed
    /// VM's mappings, before any successor can be admitted.
    fn join_physical_callbacks(&self, seal: &<Self::Brand as CarrierCustodyBrand>::Seal);

    /// Release the carrier custody bound to `destroying`'s generation. Take
    /// the carrier's outer locks first, then [`DestroyingLedger::lock`] (it
    /// re-checks the exact generation and terminalizes its records); return
    /// what must outlive the physical proof, with that guard's
    /// [`CarrierVmDestroyingGuard::terminalized`] proof. The proof's `'id`
    /// is this round's: no other ledger's guard can mint it.
    #[allow(clippy::type_complexity)]
    fn release_destroyed<'id>(
        &self,
        seal: &<Self::Brand as CarrierCustodyBrand>::Seal,
        destroying: DestroyingLedger<'id, '_, Self::Brand>,
    ) -> Result<
        (
            <Self::Brand as CarrierCustodyBrand>::Released,
            DestroyingTerminalized<'id>,
        ),
        CarrierVmCustodyError,
    >;

    /// Prove every physical grant into the destroyed VM settled. A failure
    /// retains the exact Destroying generation.
    fn settle_physical_grants(
        &self,
        seal: &<Self::Brand as CarrierCustodyBrand>::Seal,
    ) -> Result<(), UnsettledPhysicalGrants>;

    /// Publish the physical VM release while the ledger still bars a
    /// successor. This callback must not re-enter the ledger.
    fn vm_released(&self, seal: &<Self::Brand as CarrierCustodyBrand>::Seal);
}

/// Commit the destroy of `Destroying(generation)`: join the carrier's
/// physical callbacks, release its generation-bound custody with the
/// ledger's records terminalized, prove the physical grants settled, and
/// only then drop the released custody and publish Vacant.
///
/// The carrier's release is bound to this ledger by type
/// ([`DestroyingLedger`]). Every refusal after the release parks the
/// released custody in this ledger and retains the exact Destroying
/// generation, which cannot admit a successor, return to Live or free
/// unknown backing. Calling `commit_destroy` again for that generation is
/// the retry: it takes the parked custody back instead of releasing again.
pub fn commit_destroy<V: CarrierVmHandle>(
    seal: &<V::Brand as CarrierCustodyBrand>::Seal,
    vm: &V,
    generation: CarrierVmGeneration,
) -> Result<(), CarrierVmCustodyError> {
    let owner = vm.ledger(seal).claim_release(generation)?;
    commit_owned(seal, vm, owner)
}

/// Only the claimed owner can release or publish this generation.
fn commit_owned<V: CarrierVmHandle>(
    seal: &<V::Brand as CarrierCustodyBrand>::Seal,
    vm: &V,
    mut owner: ReleaseOwner<'_, V::Brand>,
) -> Result<(), CarrierVmCustodyError> {
    let ledger = vm.ledger(seal);
    let generation = owner.generation;
    // Join physical callbacks before publishing Vacant: a successor VM
    // must never race an old callback through the process-global ABI view.
    vm.join_physical_callbacks(seal);
    if owner.released.is_none() {
        owner.released = Some(DestroyingLedger::scope(ledger, generation, |destroying| {
            vm.release_destroyed(seal, destroying)
        })?);
    }
    if vm.settle_physical_grants(seal).is_err() {
        return Err(CarrierVmCustodyError::UnsettledPhysicalGrants);
    }
    CarrierVmLedger::<V::Brand>::terminal_check(&ledger.state.lock(), generation)?;
    // Dropping the custody may settle record pins through the ledger, so it
    // runs outside the ledger lock; the Vacant publish re-checks.
    drop(owner.released.take());
    vm.vm_released(seal);
    ledger.finish_destroy(&mut owner)
}

/// Which generation a [`destroy_vm_with_custody`] destroys.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CarrierVmDestroyTarget {
    /// The Live generation.
    Live,
    /// The exact Creating generation, rolling back a failed setup.
    Creating(CarrierVmGeneration),
}

/// Where a Live-target [`destroy_vm_with_custody`] enters, by lifecycle.
enum LiveDestroyEntry {
    /// `Live(generation)` became `Destroying(generation)`: destroy the VM.
    Begin(CarrierVmGeneration),
    /// The VM of `Destroying(generation)` is already destroyed and a refused
    /// commit parked its released custody, taken back here: retry the commit.
    RetryRelease(CarrierVmGeneration),
    /// Another caller owns the raw destroy or release. The epoch identifies
    /// the release edge to enrol on before probing and rerunning.
    ReleasePending(CarrierVmGeneration, u64),
    /// No VM and no custody left: the destroy is done.
    Vacant,
}

/// Why a [`destroy_vm_with_custody`] failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CarrierVmDestroyError {
    /// The ledger is Creating: no Live generation to destroy.
    NoLiveGeneration,
    /// The ledger is not Creating at the named generation.
    NoExactCreating(CarrierVmGeneration),
    /// A ledger transition was refused.
    Transition {
        /// The transition's name, for the carrier's message.
        transition: &'static str,
        /// The refusal.
        error: CarrierVmCustodyError,
    },
    /// The backend destroy failed; the exact custody is retained.
    Backend {
        /// The backend's status word.
        status: Stage2Status,
        /// Which custody was retained.
        target: CarrierVmDestroyTarget,
    },
}

/// Destroy the carrier's VM under custody. A Live target goes
/// `Live → Destroying`, runs the raw destroy, and commits
/// ([`commit_destroy`]) or restores `Live` on failure. A Live target that
/// finds `Destroying` with its refused commit's parked custody retries that
/// commit (the VM is already destroyed), and one that finds `Vacant` is
/// done. A Creating target
/// keeps its exact Creating custody on failure and, on success,
/// terminalizes the generation's records and returns to Vacant.
pub fn destroy_vm_with_custody<V: CarrierVmHandle>(
    seal: &<V::Brand as CarrierCustodyBrand>::Seal,
    vm: &V,
    target: CarrierVmDestroyTarget,
) -> Result<(), CarrierVmDestroyError> {
    let ledger = vm.ledger(seal);
    let transition = |transition: &'static str| {
        move |error| CarrierVmDestroyError::Transition { transition, error }
    };
    let generation = match target {
        CarrierVmDestroyTarget::Live => {
            let mut expected = None;
            loop {
                match ledger.enter_live_destroy(expected)? {
                    LiveDestroyEntry::Begin(generation) => {
                        vm.destroy_begun(seal);
                        break generation;
                    }
                    LiveDestroyEntry::RetryRelease(generation) => {
                        expected = Some(generation);
                        #[cfg(test)]
                        let before_claim = { ledger.before_claim_hold.lock().as_ref().cloned() };
                        #[cfg(test)]
                        if let Some(hold) = before_claim {
                            hold.wait();
                        }
                        let owner = match ledger.claim_release(generation) {
                            Err(CarrierVmCustodyError::DestroyInFlight) => {
                                // Re-probe the exact generation under the state
                                // lock. Waiting on the phase alone could enrol
                                // on a successor's release after this one ends.
                                #[cfg(test)]
                                if let Some(hold) = ledger.claim_conflict_hold.lock().take() {
                                    hold.wait();
                                    hold.wait();
                                }
                                continue;
                            }
                            Err(
                                CarrierVmCustodyError::LifecycleConflict
                                | CarrierVmCustodyError::StaleGeneration,
                            ) => continue,
                            result => result.map_err(transition("commit_destroy"))?,
                        };
                        commit_owned(seal, vm, owner).map_err(transition("commit_destroy"))?;
                        return Ok(());
                    }
                    LiveDestroyEntry::Vacant => return Ok(()),
                    LiveDestroyEntry::ReleasePending(generation, epoch) => {
                        expected = Some(generation);
                        #[cfg(test)]
                        ledger.pause_before_enrolment();
                        ledger.await_release_edge(epoch);
                    }
                }
            }
        }
        CarrierVmDestroyTarget::Creating(generation) => {
            if ledger.creating_generation() != Some(generation) {
                return Err(CarrierVmDestroyError::NoExactCreating(generation));
            }
            generation
        }
    };

    let status = vm.destroy_vm(seal);
    if status != 0 {
        if matches!(target, CarrierVmDestroyTarget::Live) {
            ledger.abort_raw_destroy(generation);
        }
        return Err(CarrierVmDestroyError::Backend { status, target });
    }

    match target {
        CarrierVmDestroyTarget::Live => {
            let owner = ledger.raw_destroy_finished(generation);
            commit_owned(seal, vm, owner).map_err(transition("commit_destroy"))?;
            Ok(())
        }
        CarrierVmDestroyTarget::Creating(_) => ledger
            .abort_created_vm_after_raw_destroy(seal, generation)
            .map_err(transition("abort_created_vm")),
    }
}

#[cfg(test)]
mod tests;
