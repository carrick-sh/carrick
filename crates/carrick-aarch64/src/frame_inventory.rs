//! # Frame Inventory
//!
//! Monotonic tracking and publication of stage-2 physical frame allocations,
//! COW extents, and alias inventory transactions. ISA-mechanic free: a
//! carrier holds the ledger under its own lock and supplies stage-2 and
//! custody authority from its own layer.
//!
//! Moved verbatim from `carrick-vmm-hvf`'s `trap/frame_inventory.rs` and
//! `trap/global_frame.rs` (#3352 S3-P2a, cluster 2); see the PR for the
//! per-item equivalence. The bodies keep their nested `if`s and doc links
//! verbatim, so this module carries the same lint allowances
//! `carrick-vmm-hvf`'s crate root gave them.
#![allow(
    clippy::collapsible_if,
    clippy::manual_is_multiple_of,
    rustdoc::broken_intra_doc_links
)]

use crate::alias_registry::*;
use carrick_abi::align_down_u64 as align_down;
use carrick_hal::trap::TrapError;

/// A carrier's inventory brand, and the authority to mint and edit inventory
/// state of it (#3488).
///
/// A carrier implements this for its own private brand type, with a `Seal`
/// type only the carrier can construct: private fields, no `Default`, no
/// public constructor. Every constructor, mutator and unwrap of a
/// [`Sealed`] inventory value, and of the [`PendingGlobalFrameRetirementQueue`],
/// demands a `&Self::Seal`, so a caller generic over the brand holds no way
/// to make, edit or take apart another carrier's inventory. Reads stay open
/// through `Deref`.
///
/// A carrier that owns its brand builds and edits state with its seal:
///
/// ```
/// use carrick_aarch64::frame_inventory::{
///     InventoryOwner, InventoryStage2OwnerIdentity, Sealed, SealedFrameInventory, Stage2Owner,
/// };
/// #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
/// struct Brand;
/// struct Seal(());
/// impl InventoryOwner for Brand {
///     type Seal = Seal;
/// }
/// let owner: Stage2Owner<Brand> = Sealed::new(
///     &Seal(()),
///     InventoryStage2OwnerIdentity { host_addr: 0x1000, generation: 3 },
/// );
/// assert_eq!(owner.generation, 3);
/// let mut inventory = SealedFrameInventory::<Brand>::new_default(&Seal(()));
/// inventory.edit(&Seal(())).initialized = true;
/// assert!(inventory.initialized);
/// ```
///
/// Outside the carrier, the carrier's brand cannot be named:
///
/// ```compile_fail,E0603
/// use carrick_aarch64::frame_inventory::{InventoryOwner, SealedFrameInventory};
/// mod carrier {
///     // The carrier's brand: private to the carrier, like HVF's
///     // `HvfInventoryBrand`.
///     #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
///     struct Brand;
/// }
/// fn forge() -> SealedFrameInventory<carrier::Brand> {
///     todo!()
/// }
/// ```
///
/// A forger that conjures a seal from a public trait (`Default` here) fails
/// where inference instantiates it with the carrier's brand, because the
/// carrier's seal has no public constructor:
///
/// ```compile_fail,E0277
/// use carrick_aarch64::frame_inventory::{
///     InventoryOwner, InventoryStage2OwnerIdentity, Sealed, Stage2Owner,
/// };
/// mod carrier {
///     use carrick_aarch64::frame_inventory::{InventoryOwner, Stage2Owner};
///     #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
///     pub struct Brand(());
///     pub struct Seal(());
///     impl InventoryOwner for Brand {
///         type Seal = Seal;
///     }
///     // The carrier accepts owners of its own brand, so a caller's generic
///     // owner infers `O = Brand` here without ever naming it.
///     pub fn accept(_owner: Stage2Owner<Brand>) {}
/// }
/// fn forge<O: InventoryOwner>() -> Stage2Owner<O>
/// where
///     O::Seal: Default,
/// {
///     Sealed::new(
///         &O::Seal::default(),
///         InventoryStage2OwnerIdentity { host_addr: 0, generation: 0 },
///     )
/// }
/// fn attack() {
///     carrier::accept(forge());
/// }
/// ```
///
/// The brand itself is a plain zero-sized marker, so it carries the
/// standard traits the moved items derive (`Copy`, `Ord`, `Default`,
/// `Debug`, `Hash`); the authority is the `Seal`, never the brand.
pub trait InventoryOwner: Copy + Ord + Default + core::fmt::Debug + core::hash::Hash {
    /// The carrier-held construction and mutation authority for inventory
    /// state of this brand.
    type Seal;
}

/// One inventory value `T` held under brand `O`.
///
/// Fields are private, so a value exists only through [`Sealed::new`], is
/// edited only through [`Sealed::edit`] and taken apart only through
/// [`Sealed::into_inner`]; each takes `O`'s seal.
///
/// What `Sealed` seals is construction, field edits and unwrapping. A holder
/// of two `&mut Sealed<O, T>` can still exchange the two whole values
/// (`mem::swap`), as with any `&mut`; the carrier never hands `&mut` to a
/// sealed value outside itself. The shared frame registry, which borrowed
/// inventories reach through a cloneable handle, hands out no `&mut` at all
/// without the seal (see [`SharedFrameRegistry`]). Reads borrow `T` through
/// `Deref`, and `Debug` prints exactly `T`'s `Debug`.
///
/// Without a seal there is no constructor, no field literal, no edit and no
/// unwrap:
///
/// ```compile_fail,E0061
/// use carrick_aarch64::frame_inventory::{
///     InventoryOwner, InventoryStage2OwnerIdentity, Sealed, Stage2Owner,
/// };
/// fn forge<O: InventoryOwner>() -> Stage2Owner<O> {
///     Sealed::new(InventoryStage2OwnerIdentity { host_addr: 0, generation: 0 })
/// }
/// ```
///
/// ```compile_fail,E0451
/// use carrick_aarch64::frame_inventory::{InventoryOwner, InventoryStage2OwnerIdentity, Stage2Owner};
/// fn forge<O: InventoryOwner>() -> Stage2Owner<O> {
///     Stage2Owner::<O> {
///         value: InventoryStage2OwnerIdentity { host_addr: 0, generation: 0 },
///         owner: core::marker::PhantomData,
///     }
/// }
/// ```
///
/// ```compile_fail,E0594
/// use carrick_aarch64::frame_inventory::{InventoryOwner, SealedFrameInventory, Stage2Owner};
/// // Reads go through `Deref`; there is no `DerefMut`.
/// fn widen<O: InventoryOwner>(inventory: &mut SealedFrameInventory<O>, owner: &mut Stage2Owner<O>) {
///     inventory.initialized = true;
///     owner.generation = 0;
/// }
/// ```
///
/// ```compile_fail,E0596
/// use carrick_aarch64::frame_inventory::{InventoryOwner, SealedFrameInventory};
/// // Nor can a reader reach a mutator of a nested ledger.
/// fn wipe<O: InventoryOwner>(inventory: &mut SealedFrameInventory<O>) {
///     inventory.extents.clear();
/// }
/// ```
///
/// ```compile_fail,E0596
/// use carrick_aarch64::frame_inventory::{InventoryOwner, SealedFrameInventory};
/// // The shared frame registry is sealed inside its lock, so cloning the
/// // `Arc` out of a borrowed inventory grants no edit either.
/// fn wipe<O: InventoryOwner>(inventory: &SealedFrameInventory<O>) {
///     let frames = inventory.frames.clone();
///     frames.lock().references.clear();
/// }
/// ```
///
/// ```compile_fail,E0061
/// use carrick_aarch64::frame_inventory::{InventoryOwner, SealedFrameInventory};
/// fn wipe<O: InventoryOwner>(inventory: &mut SealedFrameInventory<O>) {
///     inventory.edit().extents.clear();
/// }
/// ```
///
/// ```compile_fail,E0061
/// use carrick_aarch64::frame_inventory::{HvpatchFrameInventory, InventoryOwner, SealedFrameInventory};
/// fn take<O: InventoryOwner>(inventory: SealedFrameInventory<O>) -> HvpatchFrameInventory<O> {
///     inventory.into_inner()
/// }
/// ```
///
/// An armed span is found only under the seal: the sealed lookup takes it,
/// and the unsealed scan is crate-private.
///
/// ```compile_fail,E0061
/// use carrick_aarch64::frame_inventory::{InventoryOwner, SealedCowArmedRanges};
/// fn probe<O: InventoryOwner>(ranges: &SealedCowArmedRanges<O>) {
///     let _ = ranges.span_for(0x1000);
/// }
/// ```
///
/// ```compile_fail,E0624
/// use carrick_aarch64::frame_inventory::{CowArmedRanges, InventoryOwner, SealedCowArmedRanges};
/// fn probe<O: InventoryOwner>(ranges: &SealedCowArmedRanges<O>) {
///     let raw: &CowArmedRanges = ranges;
///     let _ = raw.span_for(0x1000);
/// }
/// ```
pub struct Sealed<O: InventoryOwner, T> {
    value: T,
    owner: core::marker::PhantomData<fn() -> O>,
}

impl<O: InventoryOwner, T> Sealed<O, T> {
    /// Hold `value` under brand `O`. The seal is the construction authority.
    pub const fn new(_seal: &O::Seal, value: T) -> Self {
        Self {
            value,
            owner: core::marker::PhantomData,
        }
    }

    /// Edit the held value. The seal is the mutation authority.
    pub fn edit(&mut self, _seal: &O::Seal) -> &mut T {
        &mut self.value
    }

    /// Take the held value out of the brand.
    pub fn into_inner(self, _seal: &O::Seal) -> T {
        self.value
    }
}

impl<O: InventoryOwner, T> core::ops::Deref for Sealed<O, T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.value
    }
}

// Not derived: a derive would bound every impl on `O`, and print the
// wrapper. Each forwards to `T` exactly, so `Debug` text, equality and order
// are those of the value the carrier held before the brand was added.
impl<O: InventoryOwner, T: Clone> Clone for Sealed<O, T> {
    fn clone(&self) -> Self {
        Self {
            value: self.value.clone(),
            owner: core::marker::PhantomData,
        }
    }
}

impl<O: InventoryOwner, T: Copy> Copy for Sealed<O, T> {}

impl<O: InventoryOwner, T: core::fmt::Debug> core::fmt::Debug for Sealed<O, T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.value.fmt(f)
    }
}

impl<O: InventoryOwner, T: PartialEq> PartialEq for Sealed<O, T> {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value
    }
}

impl<O: InventoryOwner, T: Eq> Eq for Sealed<O, T> {}

/// A stage-2 owner identity under brand `O`: only `O`'s carrier mints one.
pub type Stage2Owner<O> = Sealed<O, InventoryStage2OwnerIdentity>;
/// A carrier's frame registry under brand `O`.
pub type SealedFrameRegistry<O> = Sealed<O, InventoryFrameRegistry>;

/// The process-shared frame registry of brand `O` (was
/// `Arc<Mutex<InventoryFrameRegistry>>`).
///
/// A clone shares the same registry, exactly like the `Arc` it wraps, but
/// grants no edit: [`Self::lock`] hands out a guard that reads the registry
/// and yields `&mut` only under `O`'s seal, so code holding borrowed
/// inventories can neither edit a registry nor swap two of them.
///
/// ```compile_fail,E0596
/// use carrick_aarch64::frame_inventory::{InventoryOwner, SealedFrameInventory};
/// fn wipe<O: InventoryOwner>(inventory: &SealedFrameInventory<O>) {
///     let frames = inventory.frames.clone();
///     frames.lock().references.clear();
/// }
/// ```
///
/// ```compile_fail,E0596
/// use carrick_aarch64::frame_inventory::{InventoryOwner, SealedFrameInventory};
/// // No whole-value replacement either: two locked registries cannot be
/// // swapped without the seal.
/// fn swap<O: InventoryOwner>(a: &SealedFrameInventory<O>, b: &SealedFrameInventory<O>) {
///     let (left, right) = (a.frames.clone(), b.frames.clone());
///     core::mem::swap(&mut *left.lock(), &mut *right.lock());
/// }
/// ```
///
/// ```compile_fail,E0616
/// use carrick_aarch64::frame_inventory::{InventoryOwner, SealedFrameInventory};
/// // The `Arc<Mutex<..>>` inside is not reachable.
/// fn take<O: InventoryOwner>(inventory: &SealedFrameInventory<O>) {
///     let _ = inventory.frames.shared.clone();
/// }
/// ```
pub struct SharedFrameRegistry<O: InventoryOwner> {
    shared: std::sync::Arc<parking_lot::Mutex<SealedFrameRegistry<O>>>,
}

impl<O: InventoryOwner> SharedFrameRegistry<O> {
    /// A fresh shared registry holding `registry`. The seal is the
    /// construction authority.
    pub fn new(seal: &O::Seal, registry: InventoryFrameRegistry) -> Self {
        Self {
            shared: std::sync::Arc::new(parking_lot::Mutex::new(Sealed::new(seal, registry))),
        }
    }

    /// Lock the registry. The guard reads it; an edit needs the seal.
    pub fn lock(&self) -> FrameRegistryGuard<'_, O> {
        FrameRegistryGuard {
            guard: self.shared.lock(),
        }
    }

    /// Lock the registry if no one holds it. The guard reads it; an edit
    /// needs the seal.
    pub fn try_lock(&self) -> Option<FrameRegistryGuard<'_, O>> {
        self.shared
            .try_lock()
            .map(|guard| FrameRegistryGuard { guard })
    }

    /// Whether `self` and `other` are one registry (was `Arc::ptr_eq`).
    pub fn ptr_eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.shared, &other.shared)
    }
}

// Not derived: a derive would bound the impl on `O: Clone`, and print the
// `Arc`. Each forwards exactly as the former `Arc<Mutex<..>>` did.
impl<O: InventoryOwner> Clone for SharedFrameRegistry<O> {
    fn clone(&self) -> Self {
        Self {
            shared: std::sync::Arc::clone(&self.shared),
        }
    }
}

impl<O: InventoryOwner> core::fmt::Debug for SharedFrameRegistry<O> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.shared.fmt(f)
    }
}

/// A held lock on a [`SharedFrameRegistry`]. Reads go through `Deref`; there
/// is no `DerefMut`, so `&mut` to the registry exists only under the seal.
pub struct FrameRegistryGuard<'a, O: InventoryOwner> {
    guard: parking_lot::MutexGuard<'a, SealedFrameRegistry<O>>,
}

impl<O: InventoryOwner> FrameRegistryGuard<'_, O> {
    /// Edit the locked registry. The seal is the mutation authority.
    pub fn edit(&mut self, seal: &O::Seal) -> &mut InventoryFrameRegistry {
        self.guard.edit(seal)
    }

    /// The locked registry as a sealed value, for a carrier function that
    /// takes `&mut SealedFrameRegistry<O>`. The seal is the mutation
    /// authority.
    pub fn sealed_mut(&mut self, _seal: &O::Seal) -> &mut SealedFrameRegistry<O> {
        &mut self.guard
    }
}

impl<O: InventoryOwner> core::ops::Deref for FrameRegistryGuard<'_, O> {
    type Target = SealedFrameRegistry<O>;

    fn deref(&self) -> &SealedFrameRegistry<O> {
        &self.guard
    }
}
/// One mm's frame inventory under brand `O`.
pub type SealedFrameInventory<O> = Sealed<O, HvpatchFrameInventory<O>>;
/// One mm's fork-armed COW ranges under brand `O`.
pub type SealedCowArmedRanges<O> = Sealed<O, CowArmedRanges>;

/// A fresh, empty shared frame registry of brand `O`.
pub fn new_shared_frame_registry<O: InventoryOwner>(seal: &O::Seal) -> SharedFrameRegistry<O> {
    SharedFrameRegistry::new(seal, InventoryFrameRegistry::default())
}

impl<O: InventoryOwner> Sealed<O, CowArmedRanges> {
    /// The armed span containing `va`, under the seal (was the unsealed
    /// `CowArmedRanges::span_for`, which is now crate-private).
    ///
    /// The candidate carries `O`: only a lookup in `O`'s sealed ranges mints
    /// one, and only a consumer of brand `O` (its carrier) accepts it.
    pub fn span_for(&self, _seal: &O::Seal, va: u64) -> Option<ArmedSpanCandidate<O>> {
        self.value.span_for(va).map(|span| ArmedSpanCandidate {
            span,
            owner: core::marker::PhantomData,
        })
    }
}

/// What backs a freshly materialized sparse-arena extent.
#[derive(::core::clone::Clone, ::core::marker::Copy)]
pub enum SparseExtentBacking<'a> {
    /// Fresh zero-filled private anonymous frames.
    Anon,
    /// Fresh private anonymous frames initialized from an exact byte slice.
    /// Foreign copyout uses this to privatize one page from the retained
    /// immutable file recipe without publishing the whole mapping first.
    SeededAnon { bytes: &'a [u8] },
    /// A file view that supplies a guest `MAP_PRIVATE` mapping. Immutable lower
    /// files use host `MAP_PRIVATE`; mutable writable files use host
    /// `MAP_SHARED` so clean guest pages follow later file writes. Stage-1 COW
    /// keeps guest stores private in both cases.
    FileView {
        fd: std::os::fd::BorrowedFd<'a>,
        offset: u64,
        source: carrick_guest_mem::PrivateFileSource,
    },
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct InventoryStage2OwnerIdentity {
    /// Base host pointer for the complete `stage2_base/stage2_length` lease.
    pub host_addr: usize,
    /// Exact global-owner incarnation, or zero for a local/carrier lease.
    pub generation: u64,
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct InventoryExtent<O: InventoryOwner> {
    pub frame: carrick_hal::FrameId,
    pub mapping: carrick_hal::MappingId,
    pub backing: InventoryBackingIdentity,
    /// Physical stage-2 lease that contains this exact logical mapping. COW
    /// can split one large per-mm mapping into 16 KiB coverage fragments while
    /// the original host/HVF extent remains installed exactly once.
    pub stage2_base: u64,
    pub stage2_length: u64,
    /// Physical owner authenticated when this inventory mapping was published.
    /// Retirement consumes this identity instead of reconstructing authority
    /// from historical per-executor mapping rows.
    pub stage2_owner: Stage2Owner<O>,
}

/// Metadata half of lane reuse eligibility. Callers must additionally hold
/// quiescence/topology, authenticate the owner and kernel mapping, and prove
/// exclusive frame/stage-2 references before writing any byte.
pub fn cow_lane_is_unpublished<O: InventoryOwner, A>(
    key: (u64, u64),
    extent: InventoryExtent<O>,
    scope: AliasOwnershipScope,
    offset: u64,
    aliases: &[AliasBacking<A>],
) -> bool {
    const PAGE: u64 = 0x1000;
    if key.1 != 4 * PAGE
        || key.0 % (4 * PAGE) != 0
        || extent.stage2_base != key.0
        || extent.stage2_length != key.1
        || !matches!(extent.backing, InventoryBackingIdentity::Private(_))
        || extent.stage2_owner.generation == 0
        || offset >= key.1
        || offset % PAGE != 0
        || aliases.is_empty()
    {
        return false;
    }
    let Some(lane) = key.0.checked_add(offset) else {
        return false;
    };
    let Some(lane_end) = lane.checked_add(PAGE) else {
        return false;
    };
    aliases.iter().all(|alias| {
        let Some(start) = alias.ipa().checked_sub(key.0) else {
            return false;
        };
        let Some(end) = start.checked_add(alias.size() as u64) else {
            return false;
        };
        alias.sharing() == GuestMappingSharing::Private
            && alias.ownership_scope() == scope
            && alias.inventory_backing() == extent.backing
            && alias.physical_ipa() == key.0
            && alias.physical_size() as u64 == key.1
            && alias.physical_host_addr() == extent.stage2_owner.host_addr
            && alias.owner_generation() == extent.stage2_owner.generation
            && extent.stage2_owner.host_addr.checked_add(start as usize) == Some(alias.host_addr())
            && start % PAGE == 0
            && alias.size() > 0
            && alias.size() as u64 % PAGE == 0
            && end <= key.1
            && (alias.ipa() >= lane_end || end <= offset)
    })
}

#[derive(::core::fmt::Debug)]
pub struct CowInventorySplitShape<O: InventoryOwner> {
    pub old_key: (u64, u64),
    pub old: InventoryExtent<O>,
    pub fragments: Vec<(u64, u64)>,
    pub retirement: CowInventoryRetirementDecision,
    /// Every backend reference to the frame and every VM-wide Kernel mapping
    /// of it is one of this mm's own extents, both read under the frame
    /// registry. (A frame split by an earlier COW is mapped by several
    /// extents of the same mm; it is still solely owned.)
    pub sole_owner: bool,
}

#[derive(::core::clone::Clone, ::core::marker::Copy, ::core::fmt::Debug)]
pub struct CowInventoryReplacementStage<O: InventoryOwner> {
    pub gpa: u64,
    pub backing: InventoryBackingIdentity,
    pub stage2_owner: Stage2Owner<O>,
    pub existing: Option<InventoryExtent<O>>,
}

#[derive(::core::clone::Clone, ::core::marker::Copy, ::core::fmt::Debug)]
pub struct CowInventoryRetirementDecision {
    pub retire_old_frame: bool,
    pub backend_frame_references_complete: bool,
}

/// How a write fault on a fork-armed page is served.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub enum CowWriteRoute {
    /// Copy the compound to a new frame and repoint the writer at it.
    Copy,
    /// The writer is the frame's only owner: make its leaves writable in
    /// place, as Linux reuses a page whose only mapper writes it.
    ReuseSoleOwner,
}

impl<O: InventoryOwner> CowInventorySplitShape<O> {
    /// How to serve this write. Reuse needs sole ownership: no backend
    /// holder but this mm and a Kernel VM-wide mapping count of exactly this
    /// one mapping, read under the frame registry, so a sibling whose
    /// retirement decided but whose Kernel unmap is not applied yet still
    /// counts and forces a copy. The frame may be wider than the compound:
    /// nobody else maps any of it, so granting write to this compound needs
    /// no split. Only a guest-visible user write of a whole private 16 KiB
    /// compound, not retained by another projection, on the host descriptor
    /// lane qualifies.
    pub fn write_route(
        &self,
        intent: crate::vmm::FrameCowWriteIntent,
        kernel_only: bool,
        span_len: usize,
        retain_old_compound: bool,
        guest_lane: bool,
    ) -> CowWriteRoute {
        let reusable = self.sole_owner
            && intent == crate::vmm::FrameCowWriteIntent::GuestVisible
            && !kernel_only
            && span_len as u64 == CowArmedRanges::COMPOUND_SIZE
            && matches!(self.old.backing, InventoryBackingIdentity::Private(_))
            && !retain_old_compound
            && !guest_lane;
        if reusable {
            CowWriteRoute::ReuseSoleOwner
        } else {
            CowWriteRoute::Copy
        }
    }
}

#[derive(::core::clone::Clone, ::core::marker::Copy, ::core::fmt::Debug)]
pub struct InventoryMappingStage<O: InventoryOwner> {
    pub gpa: u64,
    pub length: u64,
    pub permissions: carrick_hal::MemPerms,
    pub backing: InventoryBackingIdentity,
    pub inherited_frame: Option<carrick_hal::FrameId>,
    pub stage2_lease: Option<(u64, u64)>,
    pub stage2_owner: Stage2Owner<O>,
}

#[derive(::core::clone::Clone, ::core::marker::Copy, ::core::fmt::Debug)]
pub struct CowInventoryFragment {
    pub gpa: u64,
    pub length: u64,
    pub mapping: carrick_hal::MappingId,
}

#[derive(::core::fmt::Debug)]
pub struct CowInventorySplit<O: InventoryOwner> {
    pub replacement_is_existing: bool,
    pub old_key: (u64, u64),
    pub old: InventoryExtent<O>,
    pub fragments: Vec<CowInventoryFragment>,
    pub new_key: (u64, u64),
    pub new_extent: InventoryExtent<O>,
    pub retirement: CowInventoryRetirementDecision,
}

/// A stage-2 lease as one alias row names it: the physical extent and the
/// exact global-owner incarnation the row was published under. Inventory
/// retirement selects only extents of that incarnation. An IPA is recycled to
/// a new owner once its lease retires, so a row that outlived its incarnation
/// names the successor's lease by address alone; resolving it by address
/// retired an unrelated live extent (a guest COW grant EL1 had just used, the
/// `grant is not this MM's extent` fatal).
///
/// A lease is branded with the carrier `O` that authenticated it: minting one
/// takes `O`'s seal, and only `O`'s inventory selects with it. A lease minted
/// under another brand's seal cannot select `O`'s extents:
///
/// ```compile_fail,E0308
/// use carrick_aarch64::alias_registry::AliasBacking;
/// use carrick_aarch64::frame_inventory::{AuthenticatedLease, InventoryOwner};
/// // A foreign crate's own brand and seal: it may seal ranges of its own.
/// #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
/// struct Mine;
/// struct MySeal;
/// impl InventoryOwner for Mine {
///     type Seal = MySeal;
/// }
/// mod carrier {
///     use super::*;
///     #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
///     pub struct Brand;
///     pub struct Seal(());
///     impl InventoryOwner for Brand {
///         type Seal = Seal;
///     }
///     pub fn select(_leases: &std::collections::BTreeSet<AuthenticatedLease<Brand>>) {}
/// }
/// fn attack(row: &AliasBacking<Mine>) {
///     let lease = AuthenticatedLease::<Mine>::of_alias(&MySeal, row);
///     carrier::select(&std::collections::BTreeSet::from([lease]));
/// }
/// ```
///
/// ```compile_fail,E0061
/// use carrick_aarch64::alias_registry::AliasBacking;
/// use carrick_aarch64::frame_inventory::{AuthenticatedLease, InventoryOwner};
/// fn forge<O: InventoryOwner>(row: &AliasBacking<O>) -> AuthenticatedLease<O> {
///     AuthenticatedLease::of_alias(row)
/// }
/// ```
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
    ::core::cmp::Ord,
    ::core::cmp::PartialOrd,
)]
pub struct AuthenticatedLease<O: InventoryOwner> {
    lease: (u64, u64),
    owner_generation: u64,
    owner: core::marker::PhantomData<fn() -> O>,
}

// Not derived: prints exactly the fields the carrier printed before the
// brand was added.
impl<O: InventoryOwner> core::fmt::Debug for AuthenticatedLease<O> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuthenticatedLease")
            .field("lease", &self.lease)
            .field("owner_generation", &self.owner_generation)
            .finish()
    }
}

impl<O: InventoryOwner> AuthenticatedLease<O> {
    /// The lease `alias` holds, under the incarnation it was published with.
    /// Authenticating a row is `O`'s carrier's act, so it takes `O`'s seal,
    /// and the lease is branded `O`: it selects only `O`'s extents.
    pub fn of_alias<A>(_seal: &O::Seal, alias: &AliasBacking<A>) -> Self {
        Self {
            lease: (alias.physical_ipa(), alias.physical_size() as u64),
            owner_generation: alias.owner_generation(),
            owner: core::marker::PhantomData,
        }
    }

    /// A lease named directly by its owner incarnation.
    #[cfg(any(test, feature = "test-support"))]
    pub const fn new(_seal: &O::Seal, lease: (u64, u64), owner_generation: u64) -> Self {
        Self {
            lease,
            owner_generation,
            owner: core::marker::PhantomData,
        }
    }

    /// The physical `(stage-2 base, length)` key.
    pub const fn lease(&self) -> (u64, u64) {
        self.lease
    }

    /// Whether `extent` is the incarnation this lease names.
    pub fn admits(&self, extent: &InventoryExtent<O>) -> bool {
        (extent.stage2_base, extent.stage2_length) == self.lease
            && extent.stage2_owner.generation == self.owner_generation
    }

    /// The leases in `planned` that `rows` hold, each under every incarnation
    /// a row names. A planned lease no row names retires nothing.
    pub fn from_rows<A>(
        seal: &O::Seal,
        planned: &std::collections::BTreeSet<(u64, u64)>,
        rows: &[AliasBacking<A>],
    ) -> std::collections::BTreeSet<Self> {
        rows.iter()
            .map(|row| Self::of_alias(seal, row))
            .filter(|lease| planned.contains(&lease.lease))
            .collect()
    }
}

#[derive(::core::fmt::Debug)]
pub struct InventoryLeaseRetirement<O: InventoryOwner> {
    pub mappings: Vec<((u64, u64), InventoryExtent<O>)>,
    pub frames: std::collections::BTreeSet<carrick_hal::FrameId>,
    pub stage2_leases: std::collections::BTreeSet<(u64, u64)>,
    pub stage2_population_complete: std::collections::BTreeMap<(u64, u64), bool>,
    /// Owner incarnations left in place, settled after the Kernel apply.
    pub declined: Vec<DeclinedLeaseRemainder<O>>,
}

impl<O: InventoryOwner> InventoryLeaseRetirement<O> {
    /// Room for every Kernel event the retirement can push: an unmap per
    /// mapping and, per frame, either `RetireFrame` (staged with the plan)
    /// or `RetireFrameIfLastUnmap` (decided at apply).
    pub fn event_count(&self) -> usize {
        let frames: std::collections::BTreeSet<_> = self
            .mappings
            .iter()
            .map(|(_, extent)| extent.frame)
            .collect();
        self.mappings.len().saturating_add(frames.len())
    }
}

pub struct PreparedProcessAliasRetirement<O: InventoryOwner, A> {
    pub planned_leases: std::collections::BTreeSet<(u64, u64)>,
    /// The process-visible registry revisions the plan read; `None` for a
    /// grant whose alias was never registered.
    pub visible_revisions: Option<AliasVisibleRevisions>,
    /// Every visible row naming a physical extent of the window, as the plan
    /// read them. Writers outside the MM guard only remove such rows, so a
    /// restarted plan must read strictly fewer (the restart bound), and a
    /// fatal report names the co-holder that vanished.
    pub read_rows: Vec<AliasBacking<A>>,
    pub diagnostic_before: Vec<AliasBacking<A>>,
    pub disarm_spans: Vec<CowArmedSpan>,
    pub inventory: Option<InventoryLeaseRetirement<O>>,
    pub reservation: Option<carrick_hal::FrameInventoryReservation>,
}

pub fn decrement_inventory_reference<K: Ord + Copy + std::fmt::Debug>(
    map: &mut std::collections::BTreeMap<K, usize>,
    key: K,
) -> Result<(), TrapError> {
    let count = map.get_mut(&key).ok_or_else(|| {
        TrapError::Hypervisor(format!("HVPatch COW backend reference {key:?} disappeared"))
    })?;
    *count = count.checked_sub(1).ok_or_else(|| {
        TrapError::Hypervisor(format!("HVPatch COW backend reference {key:?} underflow"))
    })?;
    if *count == 0 {
        map.remove(&key);
    }
    Ok(())
}

pub fn increment_inventory_reference<K: Ord + Copy + std::fmt::Debug>(
    map: &mut std::collections::BTreeMap<K, usize>,
    key: K,
) -> Result<(), TrapError> {
    let next = map
        .get(&key)
        .copied()
        .unwrap_or_default()
        .checked_add(1)
        .ok_or_else(|| {
            TrapError::Hypervisor(format!("HVPatch COW backend reference {key:?} exhausted"))
        })?;
    map.insert(key, next);
    Ok(())
}

#[derive(::core::fmt::Debug, ::core::default::Default)]
pub struct InventoryFrameRegistry {
    pub shared: std::collections::BTreeMap<InventoryBackingIdentity, carrick_hal::FrameId>,
    pub references: std::collections::BTreeMap<carrick_hal::FrameId, usize>,
    pub extent_references: std::collections::BTreeMap<(carrick_hal::FrameId, u64, u64), usize>,
    pub stage2_references: std::collections::BTreeMap<(u64, u64), usize>,
    /// One-shot handoffs for physical leases whose backend population reached
    /// zero while the Kernel still reported mappings outside that population.
    /// The carrier destructor consumes a token and leaves the lease parked; a
    /// later exact retirement may then take that parked lease normally.
    pub authority_retained_stage2: std::collections::BTreeSet<(u64, u64)>,
}

/// One exact global-frame owner incarnation a retirement left in place
/// because some of its frames were not retired when the batch was built.
///
/// Retirement decides from the backend population before its Kernel unmap is
/// applied. Two mms that map one frame (a fork parent and child) can both
/// decide before either applies; neither can then see that its unmap is the
/// last. The frame decision moves to the Kernel: the batch carries
/// `RetireFrameIfLastUnmap`, and the Kernel retires the frame in whichever
/// batch applies its last unmap. The owner follows the frame: after its own
/// apply, the retirement that recorded this remainder retires the owner if
/// the Kernel has retired every frame it names
/// ([`HvfVmState::settle_declined_lease_remainders`]). It is authenticated by
/// owner generation, never by address.
#[derive(::core::clone::Clone, ::core::fmt::Debug, ::core::cmp::Eq, ::core::cmp::PartialEq)]
pub struct DeclinedLeaseRemainder<O: InventoryOwner> {
    pub projection: RetiredStage2Projection<O>,
    /// The frames of this lease the retirement did not retire.
    pub frames: std::collections::BTreeSet<carrick_hal::FrameId>,
}

/// The remainders `retiring` leaves: every reusable global-frame owner
/// incarnation it unmaps without retiring its lease.
pub fn declined_lease_remainders<'e, O: InventoryOwner + 'e>(
    retiring: impl IntoIterator<Item = &'e InventoryExtent<O>>,
    retired_stage2: &std::collections::BTreeSet<(u64, u64)>,
    retired_frames: &std::collections::BTreeSet<carrick_hal::FrameId>,
) -> Vec<DeclinedLeaseRemainder<O>> {
    let mut remainders = std::collections::BTreeMap::<(u64, u64), DeclinedLeaseRemainder<O>>::new();
    for extent in retiring {
        let lease = (extent.stage2_base, extent.stage2_length);
        if retired_stage2.contains(&lease)
            || extent.stage2_owner.generation == 0
            || !is_reusable_global_frame_extent(lease.0, lease.1)
        {
            continue;
        }
        let remainder = remainders
            .entry(lease)
            .or_insert_with(|| DeclinedLeaseRemainder {
                projection: RetiredStage2Projection::from(*extent),
                frames: std::collections::BTreeSet::new(),
            });
        if !retired_frames.contains(&extent.frame) {
            remainder.frames.insert(extent.frame);
        }
    }
    remainders.into_values().collect()
}

/// Whether a retirement that leaves `frame` unretired must carry
/// `RetireFrameIfLastUnmap` for it: it removes the last backend reference
/// (`global == local`), so no backend holder remains to decide later, yet the
/// Kernel still counts mappings beyond its own. Those can only be unmaps
/// other retirements decided and have not applied: any new mapping of a
/// private frame is staged through a backend reference first. A shared-file
/// frame stays published in the registry's `shared` map for later mappers, so
/// it never carries one.
pub fn carries_conditional_retire(
    global: usize,
    local: usize,
    authoritative: Option<usize>,
    private: bool,
) -> bool {
    private && global == local && authoritative.is_some_and(|count| count > local)
}

/// Reconcile the conservative carrier handoff after the caller has applied its
/// complete stage-2 reference-count mutation while holding `frames`.
///
/// Numeric references protect a live lease directly. A zero count needs the
/// one-shot token only when Kernel authority reports mappings outside that
/// backend population, and only for a lease actually owned by the carrier
/// registry; global host-owner leases retain their independent generation-bound
/// retirement path.
pub fn reconcile_carrier_stage2_authority_retention(
    frames: &mut InventoryFrameRegistry,
    lease: (u64, u64),
    authority_population_complete: bool,
) {
    if authority_population_complete {
        frames.authority_retained_stage2.remove(&lease);
    } else if !frames.stage2_references.contains_key(&lease) {
        frames.authority_retained_stage2.insert(lease);
    }
}

/// One mm's extent ledger: exact logical `(IPA, length)` keys, plus a
/// size-class index so "which extent contains this IPA" is a lookup.
///
/// The ledger used to be a bare `BTreeMap` answered with `iter().find(..)`,
/// which made every containment question a walk of the whole mm: backing
/// maintenance asks it once per scrubbed Linux page
/// (`retained_output_lacks_exclusive_claim`), and the 2026-09-24 cpython
/// profile spent about 14% of non-guest carrier CPU in that walk under
/// `mremap` and `brk`. The index is private and every mutation goes through
/// this type, so it cannot drift from the keys it indexes. Reads borrow the
/// map through `Deref`; there is no mutable access to it.
#[derive(::core::fmt::Debug, ::core::default::Default)]
pub struct InventoryExtentMap<O: InventoryOwner> {
    extents: std::collections::BTreeMap<(u64, u64), InventoryExtent<O>>,
    /// Exact stage-2 lease to the per-mm logical extent keys it owns.
    by_lease: std::collections::BTreeMap<(u64, u64), std::collections::BTreeSet<(u64, u64)>>,
    /// `(class, start, length)` for every key, where every member of
    /// `class` has `length <= 1 << class`. A key can contain `ipa` only if it
    /// starts within its class's width below `ipa`.
    by_class: std::collections::BTreeSet<(u32, u64, u64)>,
    class_counts: std::collections::BTreeMap<u32, usize>,
}

impl<O: InventoryOwner> InventoryExtentMap<O> {
    fn class(length: u64) -> u32 {
        AliasClassIndex::<()>::class(length)
    }

    pub fn insert(
        &mut self,
        key: (u64, u64),
        extent: InventoryExtent<O>,
    ) -> Option<InventoryExtent<O>> {
        let previous = self.extents.insert(key, extent);
        if let Some(old) = previous {
            let lease = (old.stage2_base, old.stage2_length);
            if let Some(keys) = self.by_lease.get_mut(&lease) {
                keys.remove(&key);
                if keys.is_empty() {
                    self.by_lease.remove(&lease);
                }
            }
        }
        self.by_lease
            .entry((extent.stage2_base, extent.stage2_length))
            .or_default()
            .insert(key);
        if previous.is_none() {
            let class = Self::class(key.1);
            self.by_class.insert((class, key.0, key.1));
            *self.class_counts.entry(class).or_default() += 1;
        }
        previous
    }

    pub fn remove(&mut self, key: &(u64, u64)) -> Option<InventoryExtent<O>> {
        let removed = self.extents.remove(key)?;
        let lease = (removed.stage2_base, removed.stage2_length);
        if let Some(keys) = self.by_lease.get_mut(&lease) {
            keys.remove(key);
            if keys.is_empty() {
                self.by_lease.remove(&lease);
            }
        }
        let class = Self::class(key.1);
        self.by_class.remove(&(class, key.0, key.1));
        if let std::collections::btree_map::Entry::Occupied(mut count) =
            self.class_counts.entry(class)
        {
            *count.get_mut() = count.get().saturating_sub(1);
            if *count.get() == 0 {
                count.remove();
            }
        }
        Some(removed)
    }

    pub fn clear(&mut self) {
        self.extents.clear();
        self.by_lease.clear();
        self.by_class.clear();
        self.class_counts.clear();
    }

    /// Values may be edited in place; keys, and so the index, cannot be.
    #[cfg(any(test, feature = "test-support"))]
    pub fn get_mut(&mut self, key: &(u64, u64)) -> Option<&mut InventoryExtent<O>> {
        self.extents.get_mut(key)
    }

    /// The first extent, in `(start, length)` key order, whose logical IPA
    /// window contains `ipa`. Visits at most the keys each active size class
    /// can place within its own width below `ipa`: O(classes * log n +
    /// candidates), never O(extents).
    pub fn containing(&self, ipa: u64) -> Option<(&(u64, u64), &InventoryExtent<O>)> {
        let mut first: Option<(u64, u64)> = None;
        for &class in self.class_counts.keys() {
            let radius = AliasClassIndex::<()>::class_radius(class);
            let lower = ipa.saturating_sub(radius.saturating_sub(1));
            for &(_, start, length) in self
                .by_class
                .range((class, lower, 0)..=(class, ipa, u64::MAX))
            {
                note_hot_path_rows(HotPathScan::FrameExtents, 1);
                if ipa < start.saturating_add(length)
                    && first.is_none_or(|best| (start, length) < best)
                {
                    first = Some((start, length));
                }
            }
        }
        self.extents.get_key_value(&first?)
    }

    /// The extents each lease holds under exactly the incarnation it names.
    pub fn for_leases(
        &self,
        leases: &std::collections::BTreeSet<AuthenticatedLease<O>>,
    ) -> Vec<((u64, u64), InventoryExtent<O>)> {
        let mut mappings = Vec::new();
        for lease in leases {
            if let Some(keys) = self.by_lease.get(&lease.lease()) {
                for key in keys {
                    note_hot_path_rows(HotPathScan::FrameExtents, 1);
                    if let Some(&extent) = self.extents.get(key)
                        && lease.admits(&extent)
                    {
                        mappings.push((*key, extent));
                    }
                }
            }
        }
        // Preserve the former BTreeMap iteration order for inventory events.
        // Two rows naming one incarnation select its extents once.
        mappings.sort_unstable_by_key(|&(key, _)| key);
        mappings.dedup_by_key(|&mut (key, _)| key);
        mappings
    }
}

impl<O: InventoryOwner> std::ops::Deref for InventoryExtentMap<O> {
    type Target = std::collections::BTreeMap<(u64, u64), InventoryExtent<O>>;

    fn deref(&self) -> &Self::Target {
        &self.extents
    }
}

impl<'a, O: InventoryOwner> IntoIterator for &'a InventoryExtentMap<O> {
    type Item = (&'a (u64, u64), &'a InventoryExtent<O>);
    type IntoIter = std::collections::btree_map::Iter<'a, (u64, u64), InventoryExtent<O>>;

    fn into_iter(self) -> Self::IntoIter {
        self.extents.iter()
    }
}

impl<O: InventoryOwner> From<std::collections::BTreeMap<(u64, u64), InventoryExtent<O>>>
    for InventoryExtentMap<O>
{
    fn from(extents: std::collections::BTreeMap<(u64, u64), InventoryExtent<O>>) -> Self {
        extents.into_iter().collect()
    }
}

impl<O: InventoryOwner> FromIterator<((u64, u64), InventoryExtent<O>)> for InventoryExtentMap<O> {
    fn from_iter<I: IntoIterator<Item = ((u64, u64), InventoryExtent<O>)>>(iter: I) -> Self {
        let mut map = Self::default();
        for (key, extent) in iter {
            map.insert(key, extent);
        }
        map
    }
}

#[derive(::core::fmt::Debug)]
pub struct HvpatchFrameInventory<O: InventoryOwner> {
    pub initialized: bool,
    pub extents: InventoryExtentMap<O>,
    pub frames: SharedFrameRegistry<O>,
    pub alias_reservation: Option<carrick_hal::FrameInventoryReservation>,
    pub alias_commit: Option<carrick_hal::FrameInventoryCommit<()>>,
    /// Extents `stage_mapping` inserted for the alias transaction currently in
    /// flight. They name MappingIds the authority does not learn about until the
    /// commit is applied, so a CANCELLED transaction has to take them back out —
    /// see `cancel_alias_inventory`.
    pub alias_staged: Vec<((u64, u64), InventoryExtent<O>)>,
    pub process_reservation: Option<carrick_hal::FrameInventoryReservation>,
    pub process_commit: Option<carrick_hal::FrameInventoryCommit<()>>,
    pub retired_reservation: Option<carrick_hal::FrameInventoryReservation>,
    pub replacement_reservation: Option<carrick_hal::FrameInventoryReservation>,
    pub exec_commits: Option<carrick_hal::ExecInventoryCommits>,
    pub retirement_reservation: Option<carrick_hal::FrameInventoryReservation>,
    pub retirement_commit: Option<carrick_hal::FrameInventoryCommit<()>>,
    /// The mappings this mm owned at the instant its retirement was staged.
    ///
    /// `stage_retirement` pushes one `UnmapMapping` per extent and then CLEARS
    /// `extents`, so by the time the MM authority authenticates the commit the
    /// ledger it would compare against is already empty. Capturing the
    /// expectation here — in the same critical section that drains it — is what
    /// lets `HvpatchTaskInventoryAuthority::prepare_retirement` still check
    /// exactness instead of reading a ledger the commit construction emptied.
    pub retirement_expected: Vec<(carrick_hal::MappingId, carrick_hal::FrameId)>,
    /// The remainders this mm's process retirement left, consumed after its
    /// Kernel commit is applied.
    pub declined_leases: Vec<DeclinedLeaseRemainder<O>>,
}

impl<O: InventoryOwner> HvpatchFrameInventory<O> {
    /// The first extent, in `(start, length)` key order, whose logical IPA
    /// window contains `ipa`.
    pub fn extent_containing(&self, ipa: u64) -> Option<(&(u64, u64), &InventoryExtent<O>)> {
        self.extents.containing(ipa)
    }
}

impl<O: InventoryOwner> Sealed<O, HvpatchFrameInventory<O>> {
    /// An empty inventory over `frames`, the carrier-shared frame registry.
    /// Was `HvpatchFrameInventory::with_frames` (`frames` plus the derived
    /// default of every other field); the fields are spelled out because the
    /// sealed registry has no `Default`.
    pub fn with_frames(seal: &O::Seal, frames: SharedFrameRegistry<O>) -> Self {
        Sealed::new(
            seal,
            HvpatchFrameInventory {
                initialized: false,
                extents: InventoryExtentMap::default(),
                frames,
                alias_reservation: None,
                alias_commit: None,
                alias_staged: Vec::new(),
                process_reservation: None,
                process_commit: None,
                retired_reservation: None,
                replacement_reservation: None,
                exec_commits: None,
                retirement_reservation: None,
                retirement_commit: None,
                retirement_expected: Vec::new(),
                declined_leases: Vec::new(),
            },
        )
    }

    /// An empty inventory over a fresh, unshared frame registry (was
    /// `HvpatchFrameInventory::default()`).
    pub fn new_default(seal: &O::Seal) -> Self {
        Self::with_frames(seal, new_shared_frame_registry(seal))
    }
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct CowArmedSpan {
    pub va: u64,
    pub len: usize,
    pub executable: bool,
    pub kernel_only: bool,
}

/// An armed granule that has not yet been checked against the live stage-1
/// leaves. It cannot be repointed or disarmed: the one way to a
/// [`CowArmedSpan`] is [`Self::live`], which drops every page whose leaf
/// names a frame other than the faulting page's.
///
/// The candidate is branded with the carrier `O` whose sealed ranges found
/// it, so a candidate minted from another brand's ranges cannot stand in for
/// one of `O`'s.
///
/// ```compile_fail,E0308
/// use carrick_aarch64::frame_inventory::{
///     ArmedSpanCandidate, CowArmedRanges, InventoryOwner, Sealed,
/// };
/// // A foreign crate's own brand and seal: it may seal ranges of its own.
/// #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
/// struct Mine;
/// struct MySeal;
/// impl InventoryOwner for Mine {
///     type Seal = MySeal;
/// }
/// mod carrier {
///     use super::*;
///     #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
///     pub struct Brand;
///     pub struct Seal(());
///     impl InventoryOwner for Brand {
///         type Seal = Seal;
///     }
///     pub fn repoint(_candidate: ArmedSpanCandidate<Brand>) {}
/// }
/// fn attack(raw: CowArmedRanges) {
///     let mine = Sealed::<Mine, _>::new(&MySeal, raw);
///     if let Some(candidate) = mine.span_for(&MySeal, 0x1000) {
///         carrier::repoint(candidate);
///     }
/// }
/// ```
///
/// Nor can one be spelled as a literal:
///
/// ```compile_fail,E0451
/// use carrick_aarch64::frame_inventory::{ArmedSpanCandidate, CowArmedSpan, InventoryOwner};
/// fn forge<O: InventoryOwner>(span: CowArmedSpan) -> ArmedSpanCandidate<O> {
///     ArmedSpanCandidate { span, owner: core::marker::PhantomData }
/// }
/// ```
#[derive(::core::clone::Clone, ::core::marker::Copy, ::core::cmp::Eq, ::core::cmp::PartialEq)]
pub struct ArmedSpanCandidate<O: InventoryOwner> {
    span: CowArmedSpan,
    owner: core::marker::PhantomData<fn() -> O>,
}

// Not derived: prints the unbranded tuple form the carrier printed before
// the brand was added.
impl<O: InventoryOwner> core::fmt::Debug for ArmedSpanCandidate<O> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("ArmedSpanCandidate")
            .field(&self.span)
            .finish()
    }
}

impl<O: InventoryOwner> ArmedSpanCandidate<O> {
    /// The span one COW at `va` may repoint: the largest run of 4 KiB pages
    /// of the candidate, containing `va`, whose retained stage-1 output keeps
    /// the exact affine relation to `va`'s output. A page with no leaf at all
    /// cannot contradict it and stays in the span (its descriptor is
    /// preserved invalid by the repoint). `retained_output` must report the
    /// output of valid and invalid leaves alike. Without a translation for
    /// `va` itself nothing can be proven and the candidate is returned whole.
    ///
    /// Example (4 KiB-aligned region at compound offset 0x1000): the region's
    /// first eight pages were `MAP_FIXED`-replaced, so the compound at
    /// 0xC000 holds page 7 on the new frame and pages 8..10 on the old one.
    /// A write to page 8 must copy and repoint 0xD000..0x10000 only;
    /// repointing 0xC000 too aimed page 7 at a copy of the old frame's page
    /// and the guest read bytes from before the replacement.
    pub fn live(
        self,
        va: u64,
        mut retained_output: impl FnMut(u64) -> Option<u64>,
    ) -> CowArmedSpan {
        const PAGE: u64 = CowArmedRanges::PAGE_SIZE;
        let span = self.span;
        let span_end = span.va.saturating_add(span.len as u64);
        let page = va & !(PAGE - 1);
        let Some(anchor) = retained_output(page) else {
            return span;
        };
        let anchor = anchor & !(PAGE - 1);
        let mut same_frame = |candidate: u64| -> bool {
            let expected = if candidate >= page {
                anchor.checked_add(candidate - page)
            } else {
                anchor.checked_sub(page - candidate)
            };
            match retained_output(candidate) {
                None => true,
                Some(output) => expected == Some(output & !(PAGE - 1)),
            }
        };
        let first = span.va & !(PAGE - 1);
        let mut start = page;
        while start > first && same_frame(start - PAGE) {
            start -= PAGE;
        }
        let mut end = page.saturating_add(PAGE);
        while end < span_end && same_frame(end) {
            end = end.saturating_add(PAGE);
        }
        let start = start.max(span.va);
        let end = end.min(span_end);
        CowArmedSpan {
            va: start,
            len: usize::try_from(end.saturating_sub(start)).unwrap_or_default(),
            executable: span.executable,
            kernel_only: span.kernel_only,
        }
    }
}

#[derive(::core::clone::Clone, ::core::fmt::Debug, ::core::default::Default)]
pub struct CowArmedRanges {
    pub ranges: Vec<crate::vmm::ForkCowRange>,
    /// Advances on every non-empty [`Self::arm`] and never moves back (a
    /// [`Self::restore`] rolls back the ranges, not the fact that an arm
    /// write-protected leaves in between).
    generation: carrick_hal::CowArmGeneration,
}

impl CowArmedRanges {
    pub const COMPOUND_SIZE: u64 = 16 * 1024;
    pub const PAGE_SIZE: u64 = 4 * 1024;

    pub fn arm(&mut self, ranges: &[crate::vmm::ForkCowRange]) {
        if ranges.is_empty() {
            return;
        }
        self.generation = self.generation.next();
        if !self.ranges.is_empty() {
            self.ranges.retain(|old| {
                !ranges.iter().any(|r| {
                    r.va <= old.va
                        && (r.va as u128 + r.len as u128) >= (old.va as u128 + old.len as u128)
                })
            });
        }
        self.ranges.extend_from_slice(ranges);
        self.ranges.sort_by_key(|range| (range.va, range.len));
        self.ranges.dedup();
    }

    /// The arm generation a COW resolution completes under.
    pub fn generation(&self) -> carrick_hal::CowArmGeneration {
        self.generation
    }

    pub fn snapshot(&self) -> Vec<crate::vmm::ForkCowRange> {
        self.ranges.clone()
    }

    pub fn restore(&mut self, snapshot: Vec<crate::vmm::ForkCowRange>) {
        self.ranges = snapshot;
    }

    /// The armed granule around `va`, clipped to its arm. This is only a
    /// candidate: an arm is VA metadata, and a later mapping may have put a
    /// different frame under part of the granule (a `MAP_FIXED` that ends
    /// mid-compound keeps the compound's arm for its surviving pages). Only
    /// [`ArmedSpanCandidate::live`] turns it into the span a COW may repoint.
    pub(crate) fn span_for(&self, va: u64) -> Option<CowArmedSpan> {
        // A boot arena row can remain as a broad structural mapping while
        // exact post-COW/post-unmap alias fragments overlap it. The live
        // stage-1 leaf belongs to the most-specific fragment: greatest start,
        // then shortest length for equal starts. Choosing the broad row here
        // repointed an adjacent frame across the fragment boundary (a write in
        // a8-aa replaced aa-ac and corrupted musl's allocation header).
        let range = self
            .ranges
            .iter()
            .filter(|range| {
                range
                    .va
                    .checked_add(range.len as u64)
                    .is_some_and(|range_end| va >= range.va && va < range_end)
            })
            .max_by(|left, right| {
                left.va
                    .cmp(&right.va)
                    .then_with(|| right.len.cmp(&left.len))
                    // A page-granular arm (private file view) over the same
                    // range as a fork's compound arm must win: privatizing one
                    // 4 KiB page keeps its clean siblings on the page-cache
                    // view AND still armed for the fork peer, which is exact
                    // for both; privatizing the compound stops the siblings
                    // tracking the file.
                    .then_with(|| {
                        let page = |range: &crate::vmm::ForkCowRange| {
                            range.granule == crate::vmm::CowGranule::Page
                        };
                        page(left).cmp(&page(right))
                    })
            })?;
        let range_end = range.va.checked_add(range.len as u64)?;
        let granule = match range.granule {
            crate::vmm::CowGranule::Compound => Self::COMPOUND_SIZE,
            crate::vmm::CowGranule::Page => Self::PAGE_SIZE,
        };
        let granule_start = va & !(granule - 1);
        let granule_end = granule_start.checked_add(granule)?;
        let start = range.va.max(granule_start);
        let end = range_end.min(granule_end);
        Some(CowArmedSpan {
            va: start,
            len: usize::try_from(end.checked_sub(start)?).ok()?,
            executable: range.executable,
            kernel_only: range.kernel_only,
        })
    }

    /// The lowest armed range start strictly above `va`, so an unarmed write
    /// can advance to exactly where the next armed page begins.
    pub fn next_armed_start_after(&self, va: u64) -> Option<u64> {
        self.ranges
            .iter()
            .map(|range| range.va)
            .filter(|start| *start > va)
            .min()
    }

    pub fn disarm(&mut self, span: CowArmedSpan) {
        let span_end = span.va.saturating_add(span.len as u64);
        // Ranges may overlap (a page arm inside a compound arm), so there is no
        // order to search; but when none intersects the span the rebuild below
        // is the identity, and it runs once per span on every munmap.
        if !self
            .ranges
            .iter()
            .any(|range| range.va < span_end && span.va < range.va.saturating_add(range.len as u64))
        {
            return;
        }
        let mut replacement = Vec::with_capacity(self.ranges.len().saturating_add(1));
        for range in self.ranges.drain(..) {
            let range_end = range.va.saturating_add(range.len as u64);
            if range_end <= span.va || range.va >= span_end {
                replacement.push(range);
                continue;
            }
            if range.va < span.va {
                replacement.push(crate::vmm::ForkCowRange {
                    va: range.va,
                    len: usize::try_from(span.va - range.va).unwrap_or_default(),
                    executable: range.executable,
                    kernel_only: range.kernel_only,
                    granule: range.granule,
                });
            }
            if range_end > span_end {
                replacement.push(crate::vmm::ForkCowRange {
                    va: span_end,
                    len: usize::try_from(range_end - span_end).unwrap_or_default(),
                    executable: range.executable,
                    kernel_only: range.kernel_only,
                    granule: range.granule,
                });
            }
        }
        self.ranges = replacement;
    }

    pub fn overlapping(&self, va: u64, len: usize) -> Vec<crate::vmm::ForkCowRange> {
        let end = va.saturating_add(len as u64);
        self.ranges
            .iter()
            .filter_map(|range| {
                let range_end = range.va.saturating_add(range.len as u64);
                let start = range.va.max(va);
                let overlap_end = range_end.min(end);
                (start < overlap_end).then(|| crate::vmm::ForkCowRange {
                    va: start,
                    len: usize::try_from(overlap_end - start).unwrap_or_default(),
                    executable: range.executable,
                    kernel_only: range.kernel_only,
                    granule: range.granule,
                })
            })
            .collect()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn disarm_ranges(&mut self, ranges: &[crate::vmm::ForkCowRange]) {
        for range in ranges {
            self.disarm(CowArmedSpan {
                va: range.va,
                len: range.len,
                executable: range.executable,
                kernel_only: range.kernel_only,
            });
        }
    }
}

/// Whether repointing one semantic COW span leaves another Linux leaf in this
/// address space naming the same 16 KiB physical source frame.
///
/// The frame inventory is physical while Linux permissions and mappings are
/// 4 KiB-semantic. A `brk`, `mprotect`, or partial-unmap boundary can therefore
/// make one COW transaction repoint only part of a host compound. The old
/// physical frame must remain inventoried until every sibling leaf has moved;
/// otherwise the last child reference can retire stage-2 while the parent PTE
/// still names that frame.
pub fn cow_source_has_retained_sibling(
    span: CowArmedSpan,
    old_ipa: u64,
    old_physical_ipa: u64,
    mut retained_translation: impl FnMut(u64) -> Option<u64>,
) -> bool {
    const PAGE_SIZE: u64 = 4 * 1024;
    let Some(source_offset) = old_ipa.checked_sub(old_physical_ipa) else {
        return false;
    };
    let Some(source_va) = span.va.checked_sub(source_offset) else {
        return false;
    };
    let repoint_start = span.va & !(PAGE_SIZE - 1);
    let Some(span_end) = span.va.checked_add(span.len as u64) else {
        return false;
    };
    let Some(repoint_end) = span_end
        .checked_add(PAGE_SIZE - 1)
        .map(|end| end & !(PAGE_SIZE - 1))
    else {
        return false;
    };

    (0..CowArmedRanges::COMPOUND_SIZE)
        .step_by(PAGE_SIZE as usize)
        .any(|offset| {
            let Some(page_va) = source_va.checked_add(offset) else {
                return false;
            };
            if page_va >= repoint_start && page_va < repoint_end {
                return false;
            }
            let Some(expected_ipa) = old_physical_ipa.checked_add(offset) else {
                return false;
            };
            retained_translation(page_va)
                .is_some_and(|translated| align_down(translated, PAGE_SIZE) == expected_ipa)
        })
}

/// Extend the local-compound sibling check to semantic aliases elsewhere in
/// the same address space.
///
/// `aliases` must already have been authenticated against their current
/// stage-2 owner generation. This function independently requires the live
/// stage-1 leaf to preserve the exact affine IPA relation, so an old registry
/// row cannot retain inventory after its PTE was repointed.
pub fn cow_source_has_retained_projection<A>(
    span: CowArmedSpan,
    old_ipa: u64,
    old_physical_ipa: u64,
    aliases: &[AliasBacking<A>],
    mut retained_translation: impl FnMut(u64) -> Option<u64>,
) -> bool {
    const PAGE_SIZE: u64 = 4 * 1024;
    if cow_source_has_retained_sibling(span, old_ipa, old_physical_ipa, |va| {
        retained_translation(va)
    }) {
        return true;
    }
    let repoint_start = span.va & !(PAGE_SIZE - 1);
    let Some(span_end) = span.va.checked_add(span.len as u64) else {
        return false;
    };
    let Some(repoint_end) = span_end
        .checked_add(PAGE_SIZE - 1)
        .map(|end| end & !(PAGE_SIZE - 1))
    else {
        return false;
    };

    aliases.iter().any(|alias| {
        let Some(alias_ipa_end) = alias.ipa().checked_add(alias.size() as u64) else {
            return false;
        };
        (0..CowArmedRanges::COMPOUND_SIZE)
            .step_by(PAGE_SIZE as usize)
            .any(|offset| {
                let Some(expected_ipa) = old_physical_ipa.checked_add(offset) else {
                    return false;
                };
                if expected_ipa < alias.ipa() || expected_ipa >= alias_ipa_end {
                    return false;
                }
                let Some(candidate_va) = alias
                    .start()
                    .checked_add(expected_ipa.saturating_sub(alias.ipa()))
                else {
                    return false;
                };
                if candidate_va >= repoint_start && candidate_va < repoint_end {
                    return false;
                }
                retained_translation(candidate_va)
                    .is_some_and(|translated| align_down(translated, PAGE_SIZE) == expected_ipa)
            })
    })
}

pub fn final_exec_physical_extents<O: InventoryOwner>(
    inventory: &HvpatchFrameInventory<O>,
    authority: &dyn carrick_hal::FrameCowAuthority,
) -> Result<std::collections::BTreeSet<(u64, usize)>, TrapError> {
    let frames = inventory.frames.lock();
    let mut physical = std::collections::BTreeSet::new();
    let mut local_stage2_references = std::collections::BTreeMap::new();
    let mut candidate_frames_set = std::collections::BTreeSet::new();
    for extent in inventory.extents.values() {
        *local_stage2_references
            .entry((extent.stage2_base, extent.stage2_length))
            .or_insert(0usize) += 1;
        candidate_frames_set.insert(extent.frame);
    }
    let candidate_frames: Vec<carrick_hal::FrameId> = candidate_frames_set.into_iter().collect();
    let (_, frame_counts) = authority
        .retirement_batch_query(&[], &candidate_frames)
        .map_err(|error| {
            TrapError::Hypervisor(format!(
                "query exec-retirement frame inventory batch: {error}"
            ))
        })?;
    let authoritative_counts: std::collections::BTreeMap<carrick_hal::FrameId, Option<usize>> =
        candidate_frames.into_iter().zip(frame_counts).collect();

    let mut complete_frames = std::collections::BTreeSet::new();
    for (&frame, authoritative) in &authoritative_counts {
        let backend = frames.references.get(&frame).copied().ok_or_else(|| {
            TrapError::Hypervisor(format!(
                "HVPatch exec frame {frame:?} has no backend reference"
            ))
        })?;
        if *authoritative == Some(backend) {
            complete_frames.insert(frame);
        }
    }
    for (lease, local) in local_stage2_references {
        let references = frames
            .stage2_references
            .get(&lease)
            .copied()
            .ok_or_else(|| {
                TrapError::Hypervisor(format!(
                    "HVPatch stage-2 lease {lease:?} has no backend reference"
                ))
            })?;
        let all_frame_populations_complete = inventory
            .extents
            .values()
            .filter(|extent| (extent.stage2_base, extent.stage2_length) == lease)
            .all(|extent| complete_frames.contains(&extent.frame));
        if references == local && all_frame_populations_complete {
            physical.insert((
                lease.0,
                usize::try_from(lease.1).map_err(|_| TrapError::MappingTooLarge(lease.1))?,
            ));
        }
    }
    Ok(physical)
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct RetiredStage2Projection<O: InventoryOwner> {
    pub physical_ipa: u64,
    pub physical_length: u64,
    pub owner: Stage2Owner<O>,
}

impl<O: InventoryOwner> From<InventoryExtent<O>> for RetiredStage2Projection<O> {
    fn from(extent: InventoryExtent<O>) -> Self {
        Self {
            physical_ipa: extent.stage2_base,
            physical_length: extent.stage2_length,
            owner: extent.stage2_owner,
        }
    }
}
pub fn is_reusable_global_frame_extent(ipa: u64, length: u64) -> bool {
    let base = carrick_mem::memory::LINUX_HVPATCH_GLOBAL_FRAME_BASE;
    let end = base.saturating_add(carrick_mem::memory::LINUX_HVPATCH_GLOBAL_FRAME_SIZE);
    ipa >= base
        && ipa
            .checked_add(length)
            .is_some_and(|extent_end| extent_end <= end)
}

pub const PENDING_GLOBAL_FRAME_RETIREMENTS_PER_IDLE_TURN: usize = 32;
pub const PENDING_GLOBAL_FRAME_RETIREMENTS_PER_CLASS_PER_IDLE_TURN: usize =
    PENDING_GLOBAL_FRAME_RETIREMENTS_PER_IDLE_TURN / 2;

/// A carrier's queue of global-frame retirements, branded with the
/// carrier's inventory owner `O` (#3488). Every constructor and mutator
/// takes `O`'s seal, so only the carrier that owns `O` can make or drive
/// one; the item type `K` is the carrier's own retirement key.
///
/// ```compile_fail,E0107
/// use carrick_aarch64::frame_inventory::PendingGlobalFrameRetirementQueue;
/// // A key alone does not name a queue: the owner brand is required.
/// fn forge(_queue: PendingGlobalFrameRetirementQueue<u64>) {}
/// ```
///
/// ```compile_fail,E0599
/// use carrick_aarch64::frame_inventory::{InventoryOwner, PendingGlobalFrameRetirementQueue};
/// // No unsealed constructor: `Default` is gone.
/// fn forge<O: InventoryOwner>() -> PendingGlobalFrameRetirementQueue<O, u64> {
///     PendingGlobalFrameRetirementQueue::default()
/// }
/// ```
///
/// ```compile_fail,E0061
/// use carrick_aarch64::frame_inventory::{InventoryOwner, PendingGlobalFrameRetirementQueue};
/// // A queue held by `&mut` cannot be driven without the owner's seal.
/// fn drive<O: InventoryOwner>(queue: &mut PendingGlobalFrameRetirementQueue<O, u64>) {
///     queue.enqueue(7);
/// }
/// ```
pub struct PendingGlobalFrameRetirementQueue<O: InventoryOwner, K: Copy + Ord> {
    next_sequence: u64,
    by_sequence: std::collections::BTreeMap<u64, K>,
    by_item: std::collections::BTreeMap<K, Option<u64>>,
    owner: core::marker::PhantomData<fn() -> O>,
}

// Not derived: a derive would bound `O: Debug`. Prints exactly the fields
// (and type name) the derive printed before the brand was added.
impl<O: InventoryOwner, K: Copy + Ord + core::fmt::Debug> core::fmt::Debug
    for PendingGlobalFrameRetirementQueue<O, K>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PendingGlobalFrameRetirementQueue")
            .field("next_sequence", &self.next_sequence)
            .field("by_sequence", &self.by_sequence)
            .field("by_item", &self.by_item)
            .finish()
    }
}

impl<O: InventoryOwner, K: Copy + Ord> PendingGlobalFrameRetirementQueue<O, K> {
    /// An empty queue (was `Default`).
    pub fn new(_seal: &O::Seal) -> Self {
        Self {
            next_sequence: 1,
            by_sequence: std::collections::BTreeMap::new(),
            by_item: std::collections::BTreeMap::new(),
            owner: core::marker::PhantomData,
        }
    }

    fn allocate_sequence(&mut self) -> u64 {
        loop {
            let sequence = self.next_sequence;
            self.next_sequence = self.next_sequence.wrapping_add(1);
            if !self.by_sequence.contains_key(&sequence) {
                return sequence;
            }
        }
    }

    pub fn enqueue(&mut self, _seal: &O::Seal, item: K) {
        if !self.by_item.contains_key(&item) {
            let sequence = self.allocate_sequence();
            self.by_sequence.insert(sequence, item);
            self.by_item.insert(item, Some(sequence));
        }
    }

    pub fn pop_front(&mut self, _seal: &O::Seal) -> Option<K> {
        let (_, item) = self.by_sequence.pop_first()?;
        self.by_item.insert(item, None);
        Some(item)
    }

    pub fn requeue(&mut self, _seal: &O::Seal, item: K) {
        if self.by_item.get(&item) == Some(&None) {
            let sequence = self.allocate_sequence();
            self.by_sequence.insert(sequence, item);
            self.by_item.insert(item, Some(sequence));
        }
    }

    pub fn complete(&mut self, _seal: &O::Seal, item: K) {
        if let Some(Some(sequence)) = self.by_item.remove(&item) {
            self.by_sequence.remove(&sequence);
        }
    }

    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.by_item.len()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn storage_len(&self, _seal: &O::Seal) -> usize {
        self.by_sequence.len()
    }
}

#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::default::Default,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct PendingGlobalFrameRetirementTurnReport {
    pub remaining: usize,
    pub inspected_directory: usize,
    pub inspected_detached: usize,
}

impl PartialEq<usize> for PendingGlobalFrameRetirementTurnReport {
    fn eq(&self, other: &usize) -> bool {
        self.remaining == *other
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
    struct TestBrand;
    struct TestSeal(());
    impl InventoryOwner for TestBrand {
        type Seal = TestSeal;
    }
    impl crate::alias_registry::AliasRowBrand for TestBrand {
        type Seal = TestSeal;
    }
    const SEAL: TestSeal = TestSeal(());

    /// Branding adds no text: the lease and the span candidate print exactly
    /// what the carrier's unbranded types printed (#3490 review).
    #[test]
    fn branded_lease_and_candidate_debug_as_before() {
        let lease = AuthenticatedLease::<TestBrand>::new(
            &SEAL,
            (0x8000_0000_dead_0000, 0x20_0000),
            0xffff_0000_0000_0007,
        );
        assert_eq!(
            format!("{lease:?}"),
            "AuthenticatedLease { lease: (9223372040590655488, 2097152), \
             owner_generation: 18446462598732840967 }"
        );
        let candidate = ArmedSpanCandidate::<TestBrand> {
            span: CowArmedSpan {
                va: 0x7fff_0000_1000,
                len: 0x3000,
                executable: true,
                kernel_only: false,
            },
            owner: core::marker::PhantomData,
        };
        assert_eq!(
            format!("{candidate:?}"),
            "ArmedSpanCandidate(CowArmedSpan { va: 140733193392128, len: 12288, \
             executable: true, kernel_only: false })"
        );
    }

    /// The sealed queue keeps the moved queue's order and dedup: one entry
    /// per item, FIFO by sequence, a popped item requeues once, and
    /// `complete` drops it whether queued or popped. Distinct, high-bit
    /// keys so a truncating key would collide.
    #[test]
    fn sealed_retirement_queue_keeps_fifo_dedup_and_requeue() {
        let (a, b, c) = (0xdead_0000_0000_0001_u64, 0x8000_0000_0000_0002, 3);
        let mut queue = PendingGlobalFrameRetirementQueue::<TestBrand, u64>::new(&SEAL);
        queue.enqueue(&SEAL, a);
        queue.enqueue(&SEAL, b);
        queue.enqueue(&SEAL, a);
        queue.enqueue(&SEAL, c);
        assert_eq!(queue.len(), 3);
        assert_eq!(queue.storage_len(&SEAL), 3);
        assert_eq!(queue.pop_front(&SEAL), Some(a));
        // A popped item stays known (dedup) but leaves the order.
        queue.enqueue(&SEAL, a);
        assert_eq!(queue.storage_len(&SEAL), 2);
        queue.requeue(&SEAL, a);
        queue.requeue(&SEAL, b);
        assert_eq!(queue.storage_len(&SEAL), 3);
        queue.complete(&SEAL, b);
        assert_eq!(queue.pop_front(&SEAL), Some(c));
        assert_eq!(queue.pop_front(&SEAL), Some(a));
        assert_eq!(queue.pop_front(&SEAL), None);
        queue.complete(&SEAL, a);
        queue.complete(&SEAL, c);
        assert_eq!(queue.len(), 0);
    }

    /// The sealed constructors build the state the moved `Default` and
    /// `with_frames` built, share the registry they are given, and the
    /// sealed wrapper prints exactly the held value's `Debug`.
    #[test]
    fn sealed_inventory_starts_as_the_moved_default_and_shares_its_registry() {
        let parent = SealedFrameInventory::<TestBrand>::new_default(&SEAL);
        let mut child =
            SealedFrameInventory::<TestBrand>::with_frames(&SEAL, parent.frames.clone());
        assert!(!parent.initialized && parent.extents.is_empty());
        assert!(parent.alias_staged.is_empty() && parent.declined_leases.is_empty());
        assert!(parent.alias_reservation.is_none() && parent.exec_commits.is_none());
        child.frames.lock().edit(&SEAL).references.insert(
            carrick_hal::FrameId::from_kernel_allocation(
                core::num::NonZeroU64::new(0x8000_0000_0000_0007).unwrap(),
            ),
            2,
        );
        assert_eq!(parent.frames.lock().references.len(), 1);
        child.edit(&SEAL).initialized = true;
        assert!(child.initialized && !parent.initialized);
        let owner: Stage2Owner<TestBrand> = Sealed::new(
            &SEAL,
            InventoryStage2OwnerIdentity {
                host_addr: 0xffff_8000_0000_1000,
                generation: 0x8000_0000_0000_0003,
            },
        );
        assert_eq!(
            format!("{owner:?}"),
            format!("{:?}", *owner),
            "the sealed owner prints exactly the held identity"
        );
        assert_eq!(owner.into_inner(&SEAL).generation, 0x8000_0000_0000_0003);
    }

    /// A shared-file frame stays published for later mappers, so a retirement
    /// never leaves it a pending Kernel retirement a new mapping could race.
    #[test]
    fn a_shared_file_frame_never_carries_a_conditional_retire() {
        assert!(!carries_conditional_retire(1, 1, Some(2), false));
        assert!(carries_conditional_retire(1, 1, Some(2), true));
        assert!(!carries_conditional_retire(2, 1, Some(2), true));
        assert!(!carries_conditional_retire(1, 1, Some(1), true));
        assert!(!carries_conditional_retire(1, 1, None, true));
    }

    #[test]
    fn parent_arm_rollback_restores_preexisting_overlapping_ranges_exactly() {
        let broad = crate::vmm::ForkCowRange {
            va: 0x4000_0000,
            len: 0x20_000,
            executable: false,
            kernel_only: false,
            granule: crate::vmm::CowGranule::Compound,
        };
        let exact = crate::vmm::ForkCowRange {
            va: 0x4000_8000,
            len: 0x4000,
            executable: false,
            kernel_only: false,
            granule: crate::vmm::CowGranule::Compound,
        };
        let mut armed: SealedCowArmedRanges<TestBrand> =
            Sealed::new(&SEAL, CowArmedRanges::default());
        armed.edit(&SEAL).arm(&[broad]);
        let before = armed.snapshot();

        armed.edit(&SEAL).arm(&[exact]);
        armed.edit(&SEAL).disarm_ranges(&[exact]);
        assert_ne!(
            armed.ranges, before,
            "the old range-subtraction rollback is lossy"
        );

        armed.edit(&SEAL).restore(before.clone());
        assert_eq!(armed.ranges, before);
    }

    /// The refault detector separates a fork loop's in-place reuse from a
    /// livelock by the arm generation: every arm advances it, an empty arm (no
    /// leaf write-protected) does not, and a rollback of the ranges does not
    /// move it back.
    #[test]
    fn every_arm_advances_the_arm_generation_and_rollback_keeps_it() {
        let range = crate::vmm::ForkCowRange {
            va: 0x4000_0000,
            len: 0x4000,
            executable: false,
            kernel_only: false,
            granule: crate::vmm::CowGranule::Compound,
        };
        let mut armed: SealedCowArmedRanges<TestBrand> =
            Sealed::new(&SEAL, CowArmedRanges::default());
        assert_eq!(armed.generation(), carrick_hal::CowArmGeneration::UNARMED);
        armed.edit(&SEAL).arm(&[]);
        assert_eq!(armed.generation(), carrick_hal::CowArmGeneration::UNARMED);
        let before = armed.snapshot();
        armed.edit(&SEAL).arm(&[range]);
        let first = armed.generation();
        assert!(first > carrick_hal::CowArmGeneration::UNARMED);
        // Re-arming the identical range (the next fork of the loop) is a new arm.
        armed.edit(&SEAL).disarm_ranges(&[range]);
        armed.edit(&SEAL).arm(&[range]);
        let second = armed.generation();
        assert!(second > first);
        armed.edit(&SEAL).restore(before);
        assert_eq!(armed.generation(), second);
    }

    #[test]
    fn cow_lane_reuse_requires_an_unpublished_exact_owner_lane() {
        let id = |n: u64| core::num::NonZeroU64::new(n).expect("nonzero");
        let key = (0x9b00_000000, 0x4000);
        let scope = crate::alias_registry::AliasOwnershipScope::MmRootSlot {
            base: 0x3100_0000,
            size: 0x4000,
        };
        let extent = InventoryExtent::<TestBrand> {
            frame: carrick_hal::FrameId::from_kernel_allocation(id(81)),
            mapping: carrick_hal::MappingId::from_kernel_allocation(id(82)),
            backing: InventoryBackingIdentity::Private(83),
            stage2_base: key.0,
            stage2_length: key.1,
            stage2_owner: Sealed::new(
                &SEAL,
                InventoryStage2OwnerIdentity {
                    host_addr: 0x7200_0000,
                    generation: 9,
                },
            ),
        };
        let alias = crate::alias_registry::AliasBacking::<TestBrand>::from_parts(
            &SEAL,
            crate::alias_registry::AliasBackingParts {
                start: 0x6000_040000,
                ipa: key.0,
                host_addr: extent.stage2_owner.host_addr,
                size: 0x1000,
                physical_ipa: key.0,
                physical_host_addr: extent.stage2_owner.host_addr,
                physical_size: key.1 as usize,
                perms: crate::stage2::stage2_perms_bits(carrick_hal::MemPerms::ReadWrite),
                guest_writable: true,
                sharing: GuestMappingSharing::Private,
                ownership_scope: scope,
                inventory_backing: extent.backing,
                shared_key_base: None,
                shared_key_offset: 0,
                owner_generation: extent.stage2_owner.generation,
            },
        );
        assert!(cow_lane_is_unpublished(
            key,
            extent,
            scope,
            0x1000,
            &[alias]
        ));
        assert!(
            !cow_lane_is_unpublished(key, extent, scope, 0, &[alias]),
            "published lane"
        );
        assert!(
            !cow_lane_is_unpublished(key, extent, scope, 0x4000, &[alias]),
            "outside owner"
        );
        assert!(
            !cow_lane_is_unpublished(key, extent, scope, 1, &[alias]),
            "partial page"
        );
        assert!(
            !cow_lane_is_unpublished(
                key,
                extent,
                scope,
                0x1000,
                &[] as &[crate::alias_registry::AliasBacking<TestBrand>],
            ),
            "missing alias census"
        );
        for changed in [
            crate::alias_registry::AliasBacking::<TestBrand>::from_parts(
                &SEAL,
                crate::alias_registry::AliasBackingParts {
                    owner_generation: 8,
                    ..alias.parts()
                },
            ),
            crate::alias_registry::AliasBacking::<TestBrand>::from_parts(
                &SEAL,
                crate::alias_registry::AliasBackingParts {
                    ownership_scope: crate::alias_registry::AliasOwnershipScope::MmRootSlot {
                        base: 0x3200_0000,
                        size: 0x4000,
                    },
                    ..alias.parts()
                },
            ),
            crate::alias_registry::AliasBacking::<TestBrand>::from_parts(
                &SEAL,
                crate::alias_registry::AliasBackingParts {
                    size: 0x2000,
                    ..alias.parts()
                },
            ),
            crate::alias_registry::AliasBacking::<TestBrand>::from_parts(
                &SEAL,
                crate::alias_registry::AliasBackingParts {
                    host_addr: alias.host_addr() + 0x1000,
                    ..alias.parts()
                },
            ),
            crate::alias_registry::AliasBacking::<TestBrand>::from_parts(
                &SEAL,
                crate::alias_registry::AliasBackingParts {
                    physical_size: 0x8000,
                    ..alias.parts()
                },
            ),
            crate::alias_registry::AliasBacking::<TestBrand>::from_parts(
                &SEAL,
                crate::alias_registry::AliasBackingParts {
                    ipa: u64::MAX - 0x100,
                    ..alias.parts()
                },
            ),
        ] {
            assert!(
                !cow_lane_is_unpublished(key, extent, scope, 0x1000, &[alias, changed]),
                "every registered alias participates, including foreign/stale/malformed rows"
            );
        }
        let second = crate::alias_registry::AliasBacking::<TestBrand>::from_parts(
            &SEAL,
            crate::alias_registry::AliasBackingParts {
                start: alias.start() + 0x2000,
                ipa: key.0 + 0x2000,
                host_addr: alias.host_addr() + 0x2000,
                ..alias.parts()
            },
        );
        assert!(cow_lane_is_unpublished(
            key,
            extent,
            scope,
            0x1000,
            &[alias, second]
        ));
        assert!(!cow_lane_is_unpublished(
            key,
            extent,
            scope,
            0x2000,
            &[alias, second]
        ));
    }

    #[test]
    fn cow_armed_ranges_split_one_compound_and_leave_peers_armed() {
        let base = 0x4000_0000;
        let mut armed: SealedCowArmedRanges<TestBrand> =
            Sealed::new(&SEAL, CowArmedRanges::default());
        armed.edit(&SEAL).arm(&[crate::vmm::ForkCowRange {
            va: base,
            len: 4 * CowArmedRanges::COMPOUND_SIZE as usize,
            executable: false,
            kernel_only: false,
            granule: crate::vmm::CowGranule::Compound,
        }]);
        let writer = armed
            .span_for(&SEAL, base + CowArmedRanges::COMPOUND_SIZE + 8)
            .expect("second compound is armed")
            .live(base + CowArmedRanges::COMPOUND_SIZE + 8, |_| None);
        assert_eq!(writer.va, base + CowArmedRanges::COMPOUND_SIZE);
        assert_eq!(writer.len, CowArmedRanges::COMPOUND_SIZE as usize);
        armed.edit(&SEAL).disarm(writer);
        assert!(armed.span_for(&SEAL, writer.va).is_none());
        assert!(armed.span_for(&SEAL, base).is_some());
        assert!(
            armed
                .span_for(&SEAL, base + 2 * CowArmedRanges::COMPOUND_SIZE)
                .is_some()
        );
    }

    #[test]
    fn cow_armed_ranges_disjoint_overlap_query_is_empty() {
        let base = 0x4000_0000;
        let mut armed: SealedCowArmedRanges<TestBrand> =
            Sealed::new(&SEAL, CowArmedRanges::default());
        armed.edit(&SEAL).arm(&[crate::vmm::ForkCowRange {
            va: base,
            len: CowArmedRanges::COMPOUND_SIZE as usize,
            executable: false,
            kernel_only: false,
            granule: crate::vmm::CowGranule::Compound,
        }]);

        assert!(
            armed
                .overlapping(base + 2 * CowArmedRanges::COMPOUND_SIZE, 0x1000)
                .is_empty()
        );
    }

    #[test]
    fn cow_armed_ranges_prefer_exact_alias_fragment_over_broad_arena() {
        let arena = 0x0060_0000_0000;
        let alias = arena + 0xa8_000;
        let mut armed: SealedCowArmedRanges<TestBrand> =
            Sealed::new(&SEAL, CowArmedRanges::default());
        armed.edit(&SEAL).arm(&[
            crate::vmm::ForkCowRange {
                va: arena,
                len: 0x8000_0000,
                executable: false,
                kernel_only: false,
                granule: crate::vmm::CowGranule::Compound,
            },
            crate::vmm::ForkCowRange {
                va: alias,
                len: 0x2000,
                executable: false,
                kernel_only: false,
                granule: crate::vmm::CowGranule::Compound,
            },
            crate::vmm::ForkCowRange {
                va: alias + 0x2000,
                len: 0x2000,
                executable: false,
                kernel_only: false,
                granule: crate::vmm::CowGranule::Compound,
            },
        ]);

        let span = armed
            .span_for(&SEAL, alias + 0x1000)
            .expect("exact alias fragment is armed")
            .live(alias + 0x1000, |_| None);
        assert_eq!(
            span,
            CowArmedSpan {
                va: alias,
                len: 0x2000,
                executable: false,
                kernel_only: false,
            },
            "an adjacent frame at aa must not be repointed by the a8-aa COW"
        );
    }

    #[test]
    fn exclusive_claim_extent_lookup_is_bounded_by_size_classes() {
        const PAGE: u64 = 0x1000;
        const COMPOUND: u64 = CowArmedRanges::COMPOUND_SIZE;
        const FRAME_EXTENTS_BUDGET: u64 = 4;
        let unowned = Sealed::new(
            &SEAL,
            InventoryStage2OwnerIdentity {
                host_addr: 0,
                generation: 0,
            },
        );
        let extent = |stage2_base: u64, stage2_length: u64, serial: u64| InventoryExtent {
            frame: carrick_hal::FrameId::from_kernel_allocation(
                core::num::NonZeroU64::new(serial).expect("nonzero"),
            ),
            mapping: carrick_hal::MappingId::from_kernel_allocation(
                core::num::NonZeroU64::new(serial).expect("nonzero"),
            ),
            backing: InventoryBackingIdentity::Private(serial),
            stage2_base,
            stage2_length,
            stage2_owner: unowned,
        };
        let base = 0x40_0000_0000_u64;
        let mut observed = Vec::new();
        for n in [1_u64, 1_000, 10_000] {
            let mut inventory = SealedFrameInventory::<TestBrand>::new_default(&SEAL);
            inventory.edit(&SEAL).extents.insert(
                (base - 0x20_0000, 0x20_0000),
                extent(base - 0x20_0000, 0x20_0000, 1),
            );
            for index in 0..n {
                let start = base + index * 0x8000;
                inventory
                    .edit(&SEAL)
                    .extents
                    .insert((start, COMPOUND), extent(start, COMPOUND, index + 2));
            }
            let probe_key = (base + n * 0x8000, COMPOUND);
            inventory
                .edit(&SEAL)
                .extents
                .insert(probe_key, extent(probe_key.0, COMPOUND, n + 2));
            let before = crate::alias_registry::hot_path_rows_scanned(
                crate::alias_registry::HotPathScan::FrameExtents,
            );
            let found = inventory
                .extent_containing(probe_key.0 + PAGE)
                .map(|(key, _)| *key);
            let visited = crate::alias_registry::hot_path_rows_scanned(
                crate::alias_registry::HotPathScan::FrameExtents,
            ) - before;
            observed.push((n, visited));
            assert_eq!(found, Some(probe_key), "n={n}");
            assert_eq!(
                inventory.extent_containing(base - 1).map(|(key, _)| *key),
                Some((base - 0x20_0000, 0x20_0000)),
                "n={n}: the wide extent"
            );
            assert_eq!(
                inventory
                    .extent_containing(base + COMPOUND)
                    .map(|(key, _)| *key),
                None,
                "n={n}: the gap between dense extents"
            );
        }
        for &(n, visited) in &observed {
            assert!(
                visited <= FRAME_EXTENTS_BUDGET,
                "extent containment visited {visited} extents at n={n} \
                 (budget {FRAME_EXTENTS_BUDGET} + 0*n); all scales: {observed:?}"
            );
        }
    }

    #[test]
    fn cow_write_route_requires_sole_owned_private_guest_visible_compound() {
        use crate::vmm::FrameCowWriteIntent;
        let id = |n: u64| core::num::NonZeroU64::new(n).expect("nonzero");
        let compound = CowArmedRanges::COMPOUND_SIZE as usize;
        let base_extent = |backing| InventoryExtent::<TestBrand> {
            frame: carrick_hal::FrameId::from_kernel_allocation(id(301)),
            mapping: carrick_hal::MappingId::from_kernel_allocation(id(302)),
            backing,
            stage2_base: 0xa0b0_0000_0000,
            stage2_length: CowArmedRanges::COMPOUND_SIZE,
            stage2_owner: Sealed::new(
                &SEAL,
                InventoryStage2OwnerIdentity {
                    host_addr: 0x7200_0000,
                    generation: 5,
                },
            ),
        };
        let make_shape = |sole_owner, backing| CowInventorySplitShape {
            old_key: (0xa0b0_0000_0000, CowArmedRanges::COMPOUND_SIZE),
            old: base_extent(backing),
            fragments: Vec::new(),
            retirement: CowInventoryRetirementDecision {
                retire_old_frame: true,
                backend_frame_references_complete: true,
            },
            sole_owner,
        };
        let shape = make_shape(true, InventoryBackingIdentity::Private(301));
        assert_eq!(
            shape.write_route(
                FrameCowWriteIntent::GuestVisible,
                false,
                compound,
                false,
                false,
            ),
            CowWriteRoute::ReuseSoleOwner
        );
        for (intent, kernel_only, span, retain, guest_lane) in [
            (
                FrameCowWriteIntent::BackingMaintenance,
                false,
                compound,
                false,
                false,
            ),
            (
                FrameCowWriteIntent::GuestVisible,
                true,
                compound,
                false,
                false,
            ),
            (
                FrameCowWriteIntent::GuestVisible,
                false,
                0x1000,
                false,
                false,
            ),
            (
                FrameCowWriteIntent::GuestVisible,
                false,
                compound,
                true,
                false,
            ),
            (
                FrameCowWriteIntent::GuestVisible,
                false,
                compound,
                false,
                true,
            ),
        ] {
            assert_eq!(
                shape.write_route(intent, kernel_only, span, retain, guest_lane),
                CowWriteRoute::Copy,
                "{intent:?} kernel_only={kernel_only} span={span:#x} retain={retain} guest_lane={guest_lane}"
            );
        }
        let shared = make_shape(false, InventoryBackingIdentity::Private(301));
        assert_eq!(
            shared.write_route(
                FrameCowWriteIntent::GuestVisible,
                false,
                compound,
                false,
                false,
            ),
            CowWriteRoute::Copy
        );
        let file_view = make_shape(true, InventoryBackingIdentity::PrivateFileView(301));
        assert_eq!(
            file_view.write_route(
                FrameCowWriteIntent::GuestVisible,
                false,
                compound,
                false,
                false,
            ),
            CowWriteRoute::Copy
        );
    }
}
