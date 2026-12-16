//! A carrier's capability to publish retained ABI storage into its EL1-only
//! dynamic metadata aperture without copying it.
//!
//! The backend owns the stage-2 mapping, its inventory and its generation;
//! shared host code owns what is mapped, when, and in which order it retires.

use std::sync::Arc;

use carrick_el1_abi::{MetadataResolutionError, PinnedMetadataExtent};
use carrick_guest_mem::{GuestVa, HostVa};

/// Kind of ABI page inhabiting one 16 KiB granule of an `AbiSlab`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AbiSlabGranuleKind {
    /// Granule is currently vacant (unallocated); no host-shared atomic fields.
    Vacant = 0,
    /// Granule holds `[ThreadControlSlot; granule_bytes / size_of::<ThreadControlSlot>()]`.
    ControlPage = 1,
    /// Granule holds `ThreadLifecyclePage` at offset 0.
    LifecyclePage = 2,
    /// Granule holds `ThreadLedgerActivity` at offset 0.
    ActivityPage = 3,
}

impl AbiSlabGranuleKind {
    /// Decode a raw atomic tag back into its granule kind, failing closed to
    /// [`Self::Vacant`] for unrecognized tags.
    #[inline]
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::ControlPage,
            2 => Self::LifecyclePage,
            3 => Self::ActivityPage,
            _ => Self::Vacant,
        }
    }
}

/// Lock-free per-granule layout query for a dynamic ABI slab whose granules
/// can be claimed and released while the slab stays mapped in stage 2.
pub trait AbiSlabLayoutQuery: std::fmt::Debug + Send + Sync {
    /// Granule size in bytes (16 KiB).
    fn granule_bytes(&self) -> usize;
    /// Current ABI kind occupying granule `index`, or [`AbiSlabGranuleKind::Vacant`]
    /// if out of range or unoccupied.
    fn granule_kind(&self, index: usize) -> AbiSlabGranuleKind;
}

/// Exact host-shared atomic ABI layout inhabited by a [`RetainedMetadataBacking`].
#[derive(Clone, Debug)]
pub enum RetainedMetadataLayout {
    /// Non-shared scratch/test backing: no host-shared atomic fields.
    None,
    /// Dynamic multi-granule ABI slab (`ControlPage` / `LifecyclePage` / `ActivityPage`).
    AbiSlab(Arc<dyn AbiSlabLayoutQuery>),
    /// Contiguous `[ReservationNode]` bank filling `mapped_len`.
    ReservationNodes,
    /// Fork-stock lifecycle slots of stride [`crate::fork_stock::LIFECYCLE_SLOT_STRIDE`],
    /// each holding `ThreadLifecyclePage` at `+0` and
    /// `[ThreadControlSlot; THREAD_POOL_ENTRIES]` at `+LIFECYCLE_CONTROLS_OFFSET`.
    ForkLifecycleSlots,
}

/// Storage published read/write to EL1 without copying it.
///
/// # Safety
/// The range must remain allocated and at a stable address until this owner
/// drops. It must contain only shared ABI data, permit concurrent atomic
/// access, and be aligned and sized to the host's 16 KiB mapping granule.
/// The host VM object must also remain stable while published (for example,
/// MAP_SHARED backing); host COW must not replace the object mapped by HVF.
pub unsafe trait RetainedMetadataBacking: std::fmt::Debug + Send + Sync {
    fn host_base(&self) -> HostVa;
    fn mapped_len(&self) -> usize;

    /// Exact host-shared atomic ABI layout inhabited by this backing.
    fn host_shared_layout(&self) -> RetainedMetadataLayout {
        RetainedMetadataLayout::None
    }
}

/// One carrier generation's authority to map retained backings into its EL1
/// metadata aperture. Every call fails `StaleOwner` once that generation is
/// no longer live.
pub trait RetainedMetadataMapper: Send + Sync {
    type Extent: RetainedMetadataExtent;

    /// The carrier's EL1 region. The address is borrowed from this mapper's
    /// retained carrier mapping.
    fn region(&self) -> Result<core::ptr::NonNull<u8>, MetadataResolutionError>;

    /// Map `backing` into the aperture. Stage-2 publication and its inventory
    /// entry commit together before the extent is returned.
    fn map_retained(
        &self,
        backing: Arc<dyn RetainedMetadataBacking>,
    ) -> Result<Self::Extent, MetadataResolutionError>;
}

/// The owned authority to one retained mapping in its exact carrier.
/// Dropping it releases only the authority, never live backing: carrier
/// custody keeps the backing through VM destruction.
pub trait RetainedMetadataExtent: Send + Sized {
    /// A pin of this exact mapping: while one is out, the mapping and its
    /// backing stay.
    type Pin: PinnedMetadataExtent;

    /// Pin the mapping, authenticated by its carrier's exact grant identity.
    /// Fails `StaleOwner` once the mapping or its carrier generation is gone.
    fn pin(&self) -> Result<Self::Pin, MetadataResolutionError>;

    /// The EL1 address of the mapped backing's first byte, read through a pin.
    fn guest_base(&self) -> Result<GuestVa, MetadataResolutionError> {
        self.pin().map(|pin| GuestVa::new(pin.extent().base()))
    }

    /// Retire the mapping. A refused retirement returns the extent, which
    /// keeps the mapping and its backing for another attempt.
    fn try_retire(self) -> Result<(), Self>;
}
