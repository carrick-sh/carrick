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
        Some(A::guest_cow_settlement(&self.0))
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
