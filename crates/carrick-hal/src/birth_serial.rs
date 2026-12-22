//! Retained host access to distinct carrier-zone birth and MM sources.
use core::num::NonZeroU64;

/// Exact backend-issued carrier and VM incarnation, never a generation alone.
#[derive(Clone)]
pub struct BirthSourceIdentity {
    owner: std::sync::Arc<dyn core::any::Any + Send + Sync>,
    carrier: NonZeroU64,
    generation: NonZeroU64,
}
impl BirthSourceIdentity {
    pub fn from_backend_identity(
        owner: std::sync::Arc<dyn core::any::Any + Send + Sync>,
        carrier: NonZeroU64,
        generation: NonZeroU64,
    ) -> Self {
        Self {
            owner,
            carrier,
            generation,
        }
    }
}
impl PartialEq for BirthSourceIdentity {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.owner, &other.owner)
            && self.carrier == other.carrier
            && self.generation == other.generation
    }
}
impl Eq for BirthSourceIdentity {}
impl core::fmt::Debug for BirthSourceIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BirthSourceIdentity")
            .field("carrier", &self.carrier)
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum BirthSourceError {
    #[error("birth issuer belongs to a different or retired carrier VM")]
    StaleOwner,
    #[error("carrier identity space exhausted")]
    Exhausted,
}
/// Implementations own backing through every operation, authenticate the exact
/// incarnation and use its actual ZoneTables word. No borrowed/raw host pointer
/// escapes this boundary. Guest issuance accesses that same word directly.
pub trait BirthSerialSource: Send + Sync + core::fmt::Debug {
    fn identity(&self) -> &BirthSourceIdentity;
    /// Lend the retained zone's namespace under its leaf lock, waiting for a
    /// holder while `guest_runs`. After that `op` does not run on a held table:
    /// its holder may be a vCPU that never runs again.
    /// The callback must not allocate, cross venues, wake, or acquire locks.
    fn with_namespace(
        &self,
        expected: &BirthSourceIdentity,
        guest_runs: &dyn Fn() -> bool,
        op: &mut dyn FnMut(&mut carrick_sched_core::process::identity_allocator::NamespaceView<'_>),
    ) -> Result<(), BirthSourceError>;

    /// MM identities use a distinct zone word under the same retained custody.
    fn allocate_mm(
        &self,
        expected: &BirthSourceIdentity,
    ) -> Result<carrick_guest_arch::MmGeneration, BirthSourceError>;
    fn adopt_initial_mm(
        &self,
        expected: &BirthSourceIdentity,
        high_water: carrick_guest_arch::MmGeneration,
    ) -> Result<(), BirthSourceError>;

    fn allocate(&self, expected: &BirthSourceIdentity) -> Result<NonZeroU64, BirthSourceError>;
    fn adopt_initial(
        &self,
        expected: &BirthSourceIdentity,
        high_water: NonZeroU64,
    ) -> Result<(), BirthSourceError>;
    /// Only for exclusive pre-native handoff or observing already-issued births.
    /// This cannot repair identities escaped from independent live issuers.
    fn advance_past(
        &self,
        expected: &BirthSourceIdentity,
        issued: NonZeroU64,
    ) -> Result<(), BirthSourceError>;
}

/// One carrier's retained access to its initialized zone tables: the single
/// backend mechanic of a [`BirthSerialSource`]. The blanket implementation
/// authenticates the expected incarnation and serves every issuance from the
/// lent zone's own words, so each carrier supplies only custody and liveness.
pub trait RetainedBirthZone: Send + Sync + core::fmt::Debug {
    type Context: Copy + Send + Sync + zerocopy::FromZeros + 'static;
    fn source_identity(&self) -> &BirthSourceIdentity;
    /// Lend this exact live carrier's zone for `op`, or refuse a retired one.
    /// The zone stays retained, and the carrier live, through `op`.
    fn with_retained_zone<T>(
        &self,
        op: impl FnOnce(&carrick_sched_core::ZoneTables<Self::Context>) -> T,
    ) -> Result<T, BirthSourceError>;
}

/// Lend `source`'s zone only to a caller naming its exact incarnation.
fn with_expected_zone<R: RetainedBirthZone, T>(
    source: &R,
    expected: &BirthSourceIdentity,
    op: impl FnOnce(&carrick_sched_core::ZoneTables<R::Context>) -> T,
) -> Result<T, BirthSourceError> {
    if expected != source.source_identity() {
        return Err(BirthSourceError::StaleOwner);
    }
    source.with_retained_zone(op)
}

impl<R: RetainedBirthZone> BirthSerialSource for R {
    fn identity(&self) -> &BirthSourceIdentity {
        self.source_identity()
    }
    fn with_namespace(
        &self,
        expected: &BirthSourceIdentity,
        guest_runs: &dyn Fn() -> bool,
        op: &mut dyn FnMut(&mut carrick_sched_core::process::identity_allocator::NamespaceView<'_>),
    ) -> Result<(), BirthSourceError> {
        with_expected_zone(self, expected, |zone| {
            zone.namespace().with_view_while(guest_runs, op);
        })
    }
    fn allocate_mm(
        &self,
        expected: &BirthSourceIdentity,
    ) -> Result<carrick_guest_arch::MmGeneration, BirthSourceError> {
        with_expected_zone(self, expected, |zone| zone.mm_issuer().allocate())?
            .ok_or(BirthSourceError::Exhausted)
    }
    fn adopt_initial_mm(
        &self,
        expected: &BirthSourceIdentity,
        high_water: carrick_guest_arch::MmGeneration,
    ) -> Result<(), BirthSourceError> {
        if with_expected_zone(self, expected, |zone| {
            zone.mm_issuer().adopt_initial(high_water)
        })? {
            Ok(())
        } else {
            Err(BirthSourceError::StaleOwner)
        }
    }
    fn allocate(&self, expected: &BirthSourceIdentity) -> Result<NonZeroU64, BirthSourceError> {
        with_expected_zone(self, expected, |zone| zone.serial_issuer().allocate())?
            .ok_or(BirthSourceError::Exhausted)
    }
    fn adopt_initial(
        &self,
        expected: &BirthSourceIdentity,
        high_water: NonZeroU64,
    ) -> Result<(), BirthSourceError> {
        if with_expected_zone(self, expected, |zone| {
            zone.serial_issuer().adopt_initial(high_water)
        })? {
            Ok(())
        } else {
            Err(BirthSourceError::StaleOwner)
        }
    }
    fn advance_past(
        &self,
        expected: &BirthSourceIdentity,
        issued: NonZeroU64,
    ) -> Result<(), BirthSourceError> {
        with_expected_zone(self, expected, |zone| {
            zone.serial_issuer().advance_past(issued);
        })
    }
}

/// VM-free fixture backing; never part of a product capability implementation.
#[cfg(any(test, feature = "test-support"))]
pub mod test_support {
    use super::*;
    use carrick_sched_core::ZoneTables;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    pub enum OwnedZone<C: Copy + Send + Sync + zerocopy::FromZeros + 'static> {
        Shared(Arc<ZoneTables<C>>),
        Static(&'static ZoneTables<C>),
    }
    impl<C: Copy + Send + Sync + zerocopy::FromZeros + 'static> core::ops::Deref for OwnedZone<C> {
        type Target = ZoneTables<C>;
        fn deref(&self) -> &Self::Target {
            match self {
                Self::Shared(zone) => zone,
                Self::Static(zone) => zone,
            }
        }
    }
    pub struct OwnedBirthZone<C: Copy + Send + Sync + zerocopy::FromZeros + 'static> {
        pub zone: OwnedZone<C>,
        identity: BirthSourceIdentity,
        live: AtomicBool,
    }
    impl<C: Copy + Send + Sync + zerocopy::FromZeros + 'static> core::fmt::Debug for OwnedBirthZone<C> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            self.identity.fmt(f)
        }
    }
    impl<C: Copy + Send + Sync + zerocopy::FromZeros + 'static> OwnedBirthZone<C> {
        pub fn new(zone: Arc<ZoneTables<C>>) -> Self {
            Self {
                identity: BirthSourceIdentity::from_backend_identity(
                    zone.clone(),
                    NonZeroU64::MIN,
                    NonZeroU64::MIN,
                ),
                zone: OwnedZone::Shared(zone),
                live: AtomicBool::new(true),
            }
        }
        /// The fixture retains this complete initialized mapping forever.
        pub fn from_static(zone: &'static ZoneTables<C>) -> Self {
            Self {
                zone: OwnedZone::Static(zone),
                identity: BirthSourceIdentity::from_backend_identity(
                    Arc::new(()),
                    NonZeroU64::MIN,
                    NonZeroU64::MIN,
                ),
                live: AtomicBool::new(true),
            }
        }
        pub fn retire(&self) {
            self.live.store(false, Ordering::Release);
        }
    }
    impl<C: Copy + Send + Sync + zerocopy::FromZeros + 'static> RetainedBirthZone
        for OwnedBirthZone<C>
    {
        type Context = C;
        fn source_identity(&self) -> &BirthSourceIdentity {
            &self.identity
        }
        fn with_retained_zone<T>(
            &self,
            op: impl FnOnce(&ZoneTables<C>) -> T,
        ) -> Result<T, BirthSourceError> {
            if self.live.load(Ordering::Acquire) {
                Ok(op(&self.zone))
            } else {
                Err(BirthSourceError::StaleOwner)
            }
        }
    }
}
