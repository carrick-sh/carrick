//! A carrier's metadata access for the shared carrier lifecycle publisher
//! ([`carrick_kernel::dispatch::carrier_lifecycle`]) and the shared
//! reservation provider ([`CarrierReservations`]).

use std::sync::Arc;

use carrick_aarch64::persistent::Aarch64CarrierMetadata;
use carrick_el1_abi::{MetadataExtent, MetadataExtentResolver, MetadataResolutionError};
use carrick_hal::retained_metadata::{RetainedMetadataBacking, RetainedMetadataMapper};
use carrick_kernel::dispatch::mem::el1_reservations::{
    CarrierReservationAccess, CarrierReservations,
};

/// The exact carrier generation's metadata aperture.
pub(super) struct CarrierRetainedMetadata<A: Aarch64CarrierMetadata>(A);

impl<A: Aarch64CarrierMetadata> RetainedMetadataMapper for CarrierRetainedMetadata<A> {
    type Extent = <A as RetainedMetadataMapper>::Extent;

    fn region(&self) -> Result<core::ptr::NonNull<u8>, MetadataResolutionError> {
        self.0.region()
    }

    fn map_retained(
        &self,
        backing: Arc<dyn RetainedMetadataBacking>,
    ) -> Result<Self::Extent, MetadataResolutionError> {
        self.0.map_retained(backing)
    }
}

impl<A: Aarch64CarrierMetadata> MetadataExtentResolver for CarrierRetainedMetadata<A> {
    type Pin = <A as MetadataExtentResolver>::Pin;

    fn pin(&self, extent: MetadataExtent) -> Result<Self::Pin, MetadataResolutionError> {
        self.0.pin(extent)
    }
}

impl<A: Aarch64CarrierMetadata> CarrierReservationAccess for CarrierRetainedMetadata<A> {
    fn carrier_identity(&self) -> core::num::NonZeroU64 {
        A::carrier_identity(&self.0)
    }

    fn guest_cow_settlement(&self) -> Option<Arc<dyn carrick_el1_abi::CowGrantSettlement>> {
        A::guest_cow_settlement(&self.0)
    }

    fn private_file_venue(&self) -> carrick_guest_mem::PrivateFileVenue {
        A::private_file_venue(&self.0)
    }
}

pub(super) type CarrierLifecycleMappings<A> =
    carrick_kernel::dispatch::carrier_lifecycle::CarrierLifecycleMappings<
        CarrierRetainedMetadata<A>,
    >;

pub(super) fn carrier_lifecycle_mappings<V: carrick_aarch64::persistent::Aarch64PersistentCarrier>(
    access: <V::ExecutorFactoryAuthority as carrick_aarch64::persistent::Aarch64ExecutorFactory<V>>::MetadataAccess,
) -> CarrierLifecycleMappings<<V::ExecutorFactoryAuthority as carrick_aarch64::persistent::Aarch64ExecutorFactory<V>>::MetadataAccess>{
    CarrierLifecycleMappings::new(CarrierRetainedMetadata(access), V::THREAD_EXECUTORS)
}

/// The shared reservation provider over this carrier generation's metadata
/// access.
pub(super) fn carrier_reservations<A: Aarch64CarrierMetadata>(
    access: A,
) -> CarrierReservations<CarrierRetainedMetadata<A>> {
    CarrierReservations::new(CarrierRetainedMetadata(access))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoopCowSettlement;

    impl carrick_el1_abi::CowGrantSettlement for NoopCowSettlement {
        fn settle(&self, _excluded: &carrick_el1_abi::ExcludedEditor<'_>) {}

        fn release(&self, _excluded: &carrick_el1_abi::ExcludedEditor<'_>) {}
    }

    enum NeverPin {}

    // SAFETY: NeverPin is uninhabited.
    unsafe impl carrick_el1_abi::PinnedMetadataExtent for NeverPin {
        fn extent(&self) -> MetadataExtent {
            match *self {}
        }

        fn host_base(&self) -> core::ptr::NonNull<u8> {
            match *self {}
        }
    }

    enum NeverExtent {}

    impl carrick_hal::retained_metadata::RetainedMetadataExtent for NeverExtent {
        type Pin = NeverPin;

        fn pin(&self) -> Result<Self::Pin, MetadataResolutionError> {
            match *self {}
        }

        fn try_retire(self) -> Result<(), Self> {
            match self {}
        }
    }

    struct StubCarrierMetadata {
        settlement: Option<Arc<dyn carrick_el1_abi::CowGrantSettlement>>,
    }

    impl RetainedMetadataMapper for StubCarrierMetadata {
        type Extent = NeverExtent;

        fn region(&self) -> Result<core::ptr::NonNull<u8>, MetadataResolutionError> {
            Err(MetadataResolutionError::StaleOwner)
        }

        fn map_retained(
            &self,
            _backing: Arc<dyn RetainedMetadataBacking>,
        ) -> Result<Self::Extent, MetadataResolutionError> {
            Err(MetadataResolutionError::StaleOwner)
        }
    }

    impl MetadataExtentResolver for StubCarrierMetadata {
        type Pin = NeverPin;

        fn pin(&self, _extent: MetadataExtent) -> Result<Self::Pin, MetadataResolutionError> {
            Err(MetadataResolutionError::StaleOwner)
        }
    }

    impl Aarch64CarrierMetadata for StubCarrierMetadata {
        fn carrier_identity(&self) -> core::num::NonZeroU64 {
            core::num::NonZeroU64::new(1).expect("non-zero carrier id")
        }

        fn guest_cow_settlement(&self) -> Option<Arc<dyn carrick_el1_abi::CowGrantSettlement>> {
            self.settlement.clone()
        }

        fn private_file_venue(&self) -> carrick_guest_mem::PrivateFileVenue {
            carrick_guest_mem::PrivateFileVenue::OwnerGrant
        }
    }

    #[test]
    fn carrier_retained_metadata_preserves_optional_guest_cow_settlement() {
        let without = CarrierRetainedMetadata(StubCarrierMetadata { settlement: None });
        assert!(
            without.guest_cow_settlement().is_none(),
            "a carrier without host COW settlement must stay None through CarrierRetainedMetadata"
        );
        let _reservations = carrier_reservations(StubCarrierMetadata { settlement: None });

        let settler: Arc<dyn carrick_el1_abi::CowGrantSettlement> = Arc::new(NoopCowSettlement);
        let with = CarrierRetainedMetadata(StubCarrierMetadata {
            settlement: Some(Arc::clone(&settler)),
        });
        let retained = with
            .guest_cow_settlement()
            .expect("a carrier with host COW settlement must preserve Some");
        assert!(Arc::ptr_eq(&retained, &settler));
    }
}
