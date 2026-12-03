//! Neutral AArch64 foreign-MM authority, stage-1 translation, receipts, and
//! exact-target EL1 publication.
//!
//! Moved from `carrick-vmm-hvf::trap::foreign_mm` (S3-P2a, cluster 3; #3499,
//! part of #3352). Every carrier-minted value, proof, receipt, and mutable
//! state cell is branded with [`ForeignMmBrand`] and requires `&B::Seal` to
//! construct or mutate, so no crate outside the owning carrier can forge or
//! edit a carrier's foreign-MM state — even via generic type inference.

use core::fmt;
use core::marker::PhantomData;
use core::sync::atomic::AtomicUsize;
use std::sync::Arc;

use carrick_fatal::carrick_fatal;
use carrick_hal::TrapError;
use carrick_hal::foreign_mm::ForeignInstructionContentStatus;
use carrick_hal::{ForeignMmReadReceipt, ForeignMmSnapshot};
use parking_lot::{Mutex, RwLock};

use crate::code_content::ContentObservation;

pub mod el1_publication;
pub use el1_publication::{ForeignEl1Publisher, ForeignEl1Target, ForeignStage1Services};

/// Carrier brand for foreign-MM values, proofs, receipts, and core state.
///
/// Each carrier defines its own brand type and a crate-private, non-`Default`
/// [`Self::Seal`] type. Constructors, mutators, and authority accessors on the
/// branded types in this module demand `&B::Seal`, so no external crate can
/// mint or mutate a carrier's foreign-MM values, even through a generic helper
/// where type inference selects the carrier's brand.
///
/// # Safety
/// - [`Self::Seal`] must be unforgeable outside the owning carrier crate (e.g.,
///   a type with private fields, no public constructors, and no [`Default`]
///   implementation).
/// - The owning carrier must only mint [`MmRootRetirementProof<Self>`] after
///   exact stage-2 terminal custody (including every pin) has completed for the
///   reported `(base, size)` root slot, fulfilling the safety contract of
///   [`carrick_core::mm::retirement::TerminalRootProof`].
pub unsafe trait ForeignMmBrand: Copy + fmt::Debug + Eq + core::hash::Hash {
    /// Unforgeable carrier seal required to construct or mutate branded values.
    type Seal;
}

/// Carrier-owned index coordinate `(ASID, stage-1 root)` for one live HVPatch
/// address space available to foreign-MM operations.
///
/// Fields are private and [`Self::new`] requires `&B::Seal`:
///
/// ```compile_fail,E0451
/// use carrick_aarch64::foreign_mm::{CarrierForeignMmBinding, ForeignMmBrand};
/// fn forge<B: ForeignMmBrand>(
///     asid: carrick_hal::ForeignAsid,
///     stage1_root: carrick_guest_mem::Gpa,
/// ) -> CarrierForeignMmBinding<B> {
///     CarrierForeignMmBinding { asid, stage1_root }
/// }
/// ```
///
/// A generic caller cannot call [`Self::new`] without the carrier's seal:
///
/// ```compile_fail,E0061
/// use carrick_aarch64::foreign_mm::{CarrierForeignMmBinding, ForeignMmBrand};
/// fn forge<B: ForeignMmBrand>(
///     asid: carrick_hal::ForeignAsid,
///     stage1_root: carrick_guest_mem::Gpa,
/// ) -> CarrierForeignMmBinding<B> {
///     CarrierForeignMmBinding::new(asid, stage1_root)
/// }
/// ```
///
/// Even a generic forge that demands `B::Seal: Default` fails where inference
/// picks a carrier brand whose seal does not implement `Default`:
///
/// ```compile_fail,E0277
/// use carrick_aarch64::foreign_mm::{CarrierForeignMmBinding, ForeignMmBrand};
/// mod carrier {
///     use super::*;
///     #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
///     pub enum Brand {}
///     pub struct Seal(());
///     // SAFETY: `Seal` is private to `carrier` and non-`Default`.
///     unsafe impl ForeignMmBrand for Brand {
///         type Seal = Seal;
///     }
///     pub fn accept(_: CarrierForeignMmBinding<Brand>) {}
/// }
/// fn forge<B: ForeignMmBrand>(
///     asid: carrick_hal::ForeignAsid,
///     root: carrick_guest_mem::Gpa,
/// ) -> CarrierForeignMmBinding<B>
/// where
///     B::Seal: Default,
/// {
///     let seal = B::Seal::default();
///     CarrierForeignMmBinding::new(&seal, asid, root)
/// }
/// fn run(asid: carrick_hal::ForeignAsid, root: carrick_guest_mem::Gpa) {
///     carrier::accept(forge(asid, root));
/// }
/// ```
pub struct CarrierForeignMmBinding<B: ForeignMmBrand> {
    asid: carrick_hal::ForeignAsid,
    stage1_root: carrick_guest_mem::Gpa,
    _brand: PhantomData<fn() -> B>,
}

impl<B: ForeignMmBrand> Clone for CarrierForeignMmBinding<B> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<B: ForeignMmBrand> Copy for CarrierForeignMmBinding<B> {}

impl<B: ForeignMmBrand> fmt::Debug for CarrierForeignMmBinding<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CarrierForeignMmBinding")
            .field("asid", &self.asid)
            .field("stage1_root", &self.stage1_root)
            .finish()
    }
}

impl<B: ForeignMmBrand> PartialEq for CarrierForeignMmBinding<B> {
    fn eq(&self, other: &Self) -> bool {
        self.asid == other.asid && self.stage1_root == other.stage1_root
    }
}

impl<B: ForeignMmBrand> Eq for CarrierForeignMmBinding<B> {}

impl<B: ForeignMmBrand> core::hash::Hash for CarrierForeignMmBinding<B> {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        core::hash::Hash::hash(&self.asid, state);
        core::hash::Hash::hash(&self.stage1_root, state);
    }
}

impl<B: ForeignMmBrand> CarrierForeignMmBinding<B> {
    /// Mint a branded binding coordinate under the carrier's seal.
    pub fn new(
        _seal: &B::Seal,
        asid: carrick_hal::ForeignAsid,
        stage1_root: carrick_guest_mem::Gpa,
    ) -> Self {
        Self {
            asid,
            stage1_root,
            _brand: PhantomData,
        }
    }

    /// The bound ASID.
    pub fn asid(&self) -> carrick_hal::ForeignAsid {
        self.asid
    }

    /// The bound stage-1 root GPA.
    pub fn stage1_root(&self) -> carrick_guest_mem::Gpa {
        self.stage1_root
    }
}

/// Owned fields used to construct a [`CarrierForeignMmSnapshot`] under `&B::Seal`.
pub struct CarrierForeignMmSnapshotParts<B: ForeignMmBrand> {
    pub mm: carrick_hal::ForeignMmId,
    pub binding: CarrierForeignMmBinding<B>,
    pub backend_revision: carrick_hal::ForeignBackendRevision,
    pub vma_revision: carrick_hal::ForeignVmaRevision,
    pub frame_inventory_revision: carrick_hal::ForeignFrameInventoryRevision,
    pub mapping_ids: Vec<carrick_hal::MappingId>,
    pub executable_ranges: Vec<carrick_hal::ForeignExecutableRange>,
    pub readable_ranges: Vec<carrick_hal::ForeignReadableRange>,
}

/// Carrier-captured foreign-MM snapshot value.
///
/// Fields are private and construction requires `&B::Seal`:
///
/// ```compile_fail,E0451
/// use carrick_aarch64::foreign_mm::{CarrierForeignMmSnapshot, ForeignMmBrand};
/// fn forge<B: ForeignMmBrand>(s: &CarrierForeignMmSnapshot<B>) -> CarrierForeignMmSnapshot<B> {
///     CarrierForeignMmSnapshot {
///         mm: s.mm(),
///         binding: s.binding_coords(),
///         backend_revision: s.backend_revision(),
///         vma_revision: s.vma_revision(),
///         frame_inventory_revision: s.frame_inventory_revision(),
///         mapping_ids: Vec::new(),
///         executable_ranges: Vec::new(),
///         readable_ranges: Vec::new(),
///     }
/// }
/// ```
///
/// ```compile_fail,E0061
/// use carrick_aarch64::foreign_mm::{CarrierForeignMmSnapshot, ForeignMmBrand};
/// fn forge<B: ForeignMmBrand>(
///     snap: &dyn carrick_hal::ForeignMmSnapshot,
/// ) -> CarrierForeignMmSnapshot<B> {
///     CarrierForeignMmSnapshot::capture(snap)
/// }
/// ```
///
/// ```compile_fail,E0616
/// use carrick_aarch64::foreign_mm::{CarrierForeignMmSnapshot, ForeignMmBrand};
/// fn mutate<B: ForeignMmBrand>(s: &mut CarrierForeignMmSnapshot<B>) {
///     s.mapping_ids.clear();
/// }
/// ```
pub struct CarrierForeignMmSnapshot<B: ForeignMmBrand> {
    mm: carrick_hal::ForeignMmId,
    binding: CarrierForeignMmBinding<B>,
    backend_revision: carrick_hal::ForeignBackendRevision,
    vma_revision: carrick_hal::ForeignVmaRevision,
    frame_inventory_revision: carrick_hal::ForeignFrameInventoryRevision,
    mapping_ids: Vec<carrick_hal::MappingId>,
    executable_ranges: Vec<carrick_hal::ForeignExecutableRange>,
    readable_ranges: Vec<carrick_hal::ForeignReadableRange>,
}

impl<B: ForeignMmBrand> Clone for CarrierForeignMmSnapshot<B> {
    fn clone(&self) -> Self {
        Self {
            mm: self.mm,
            binding: self.binding,
            backend_revision: self.backend_revision,
            vma_revision: self.vma_revision,
            frame_inventory_revision: self.frame_inventory_revision,
            mapping_ids: self.mapping_ids.clone(),
            executable_ranges: self.executable_ranges.clone(),
            readable_ranges: self.readable_ranges.clone(),
        }
    }
}

impl<B: ForeignMmBrand> fmt::Debug for CarrierForeignMmSnapshot<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CarrierForeignMmSnapshot")
            .field("mm", &self.mm)
            .field("binding", &self.binding)
            .field("backend_revision", &self.backend_revision)
            .field("vma_revision", &self.vma_revision)
            .field("frame_inventory_revision", &self.frame_inventory_revision)
            .field("mapping_ids", &self.mapping_ids)
            .field("executable_ranges", &self.executable_ranges)
            .field("readable_ranges", &self.readable_ranges)
            .finish()
    }
}

impl<B: ForeignMmBrand> PartialEq for CarrierForeignMmSnapshot<B> {
    fn eq(&self, other: &Self) -> bool {
        self.mm == other.mm
            && self.binding == other.binding
            && self.backend_revision == other.backend_revision
            && self.vma_revision == other.vma_revision
            && self.frame_inventory_revision == other.frame_inventory_revision
            && self.mapping_ids == other.mapping_ids
            && self.executable_ranges == other.executable_ranges
            && self.readable_ranges == other.readable_ranges
    }
}

impl<B: ForeignMmBrand> Eq for CarrierForeignMmSnapshot<B> {}

impl<B: ForeignMmBrand> CarrierForeignMmSnapshot<B> {
    /// Capture a trait-object snapshot into a carrier-branded value.
    pub fn capture(seal: &B::Seal, snapshot: &dyn carrick_hal::ForeignMmSnapshot) -> Self {
        Self {
            mm: snapshot.mm(),
            binding: CarrierForeignMmBinding::new(
                seal,
                snapshot.binding().asid(),
                snapshot.binding().stage1_root(),
            ),
            backend_revision: snapshot.backend_revision(),
            vma_revision: snapshot.vma_revision(),
            frame_inventory_revision: snapshot.frame_inventory_revision(),
            mapping_ids: snapshot.mapping_ids().to_vec(),
            executable_ranges: snapshot.executable_ranges().to_vec(),
            readable_ranges: snapshot.readable_ranges().to_vec(),
        }
    }

    /// Construct a snapshot from owned parts under the carrier's seal.
    pub fn from_parts(_seal: &B::Seal, parts: CarrierForeignMmSnapshotParts<B>) -> Self {
        Self {
            mm: parts.mm,
            binding: parts.binding,
            backend_revision: parts.backend_revision,
            vma_revision: parts.vma_revision,
            frame_inventory_revision: parts.frame_inventory_revision,
            mapping_ids: parts.mapping_ids,
            executable_ranges: parts.executable_ranges,
            readable_ranges: parts.readable_ranges,
        }
    }

    /// The branded `(ASID, stage1_root)` binding coordinates.
    pub fn binding_coords(&self) -> CarrierForeignMmBinding<B> {
        self.binding
    }

    pub fn mm(&self) -> carrick_hal::ForeignMmId {
        self.mm
    }

    pub fn backend_revision(&self) -> carrick_hal::ForeignBackendRevision {
        self.backend_revision
    }

    pub fn vma_revision(&self) -> carrick_hal::ForeignVmaRevision {
        self.vma_revision
    }

    pub fn frame_inventory_revision(&self) -> carrick_hal::ForeignFrameInventoryRevision {
        self.frame_inventory_revision
    }

    pub fn mapping_ids(&self) -> &[carrick_hal::MappingId] {
        &self.mapping_ids
    }

    pub fn executable_ranges(&self) -> &[carrick_hal::ForeignExecutableRange] {
        &self.executable_ranges
    }

    pub fn readable_ranges(&self) -> &[carrick_hal::ForeignReadableRange] {
        &self.readable_ranges
    }

    /// Return a cloned snapshot with updated `mapping_ids` and
    /// `frame_inventory_revision`, sealed under `&B::Seal`.
    pub fn with_updated_inventory(
        &self,
        _seal: &B::Seal,
        mapping_ids: Vec<carrick_hal::MappingId>,
        frame_inventory_revision: carrick_hal::ForeignFrameInventoryRevision,
    ) -> Self {
        Self {
            mm: self.mm,
            binding: self.binding,
            backend_revision: self.backend_revision,
            vma_revision: self.vma_revision,
            frame_inventory_revision,
            mapping_ids,
            executable_ranges: self.executable_ranges.clone(),
            readable_ranges: self.readable_ranges.clone(),
        }
    }

    /// Whether `snapshot` has identical identity, binding, revisions, and range lists.
    pub fn matches(&self, snapshot: &dyn carrick_hal::ForeignMmSnapshot) -> bool {
        self.mm == snapshot.mm()
            && self.binding.asid == snapshot.binding().asid()
            && self.binding.stage1_root == snapshot.binding().stage1_root()
            && self.backend_revision == snapshot.backend_revision()
            && self.vma_revision == snapshot.vma_revision()
            && self.frame_inventory_revision == snapshot.frame_inventory_revision()
            && self.mapping_ids.as_slice() == snapshot.mapping_ids()
            && self.executable_ranges.as_slice() == snapshot.executable_ranges()
            && self.readable_ranges.as_slice() == snapshot.readable_ranges()
    }

    /// The readable range containing `va`, if any.
    pub fn readable_range(
        &self,
        va: carrick_guest_mem::GuestVa,
    ) -> Option<carrick_hal::ForeignReadableRange> {
        self.readable_ranges
            .iter()
            .copied()
            .find(|range| range.contains(va))
    }

    // This transport resolves backing for kernel-authorized data reads and
    // instruction fetches. The kernel separately checks the requested access;
    // executable permission here must never become guest-readable permission.
    pub fn deferred_backing_remaining(&self, va: carrick_guest_mem::GuestVa) -> Option<usize> {
        self.readable_range(va)
            .map(|range| (range.end().raw() - va.raw()) as usize)
            .or_else(|| {
                self.executable_ranges
                    .iter()
                    .find(|range| range.start().raw() <= va.raw() && va.raw() < range.end().raw())
                    .map(|range| (range.end().raw() - va.raw()) as usize)
            })
    }

    /// Whether `va` falls inside a captured readable range.
    pub fn is_readable(&self, va: carrick_guest_mem::GuestVa) -> bool {
        self.readable_range(va).is_some()
    }
}

impl<B: ForeignMmBrand> carrick_hal::ForeignMmSnapshot for CarrierForeignMmSnapshot<B> {
    fn mm(&self) -> carrick_hal::ForeignMmId {
        self.mm
    }
    fn binding(&self) -> carrick_hal::ForeignMmBinding {
        carrick_hal::ForeignMmBinding::for_aarch64(self.binding.asid, self.binding.stage1_root)
    }
    fn backend_revision(&self) -> carrick_hal::ForeignBackendRevision {
        self.backend_revision
    }
    fn vma_revision(&self) -> carrick_hal::ForeignVmaRevision {
        self.vma_revision
    }
    fn frame_inventory_revision(&self) -> carrick_hal::ForeignFrameInventoryRevision {
        self.frame_inventory_revision
    }
    fn mapping_ids(&self) -> &[carrick_hal::MappingId] {
        &self.mapping_ids
    }
    fn executable_ranges(&self) -> &[carrick_hal::ForeignExecutableRange] {
        &self.executable_ranges
    }
    fn readable_ranges(&self) -> &[carrick_hal::ForeignReadableRange] {
        &self.readable_ranges
    }
}

/// Sealed VMM proof that the exact structural stage-2 record covering one
/// reusable stage-1 root slot is terminal. The runtime may authenticate these
/// coordinates against its one-shot allocator ticket; it cannot construct or
/// clone this proof itself.
///
/// Minting a proof requires the carrier's [`ForeignMmBrand::Seal`]:
///
/// ```compile_fail,E0451
/// use carrick_aarch64::foreign_mm::{ForeignMmBrand, MmRootRetirementProof};
/// fn forge<B: ForeignMmBrand>() -> MmRootRetirementProof<B> {
///     MmRootRetirementProof { root_slot: (0x1000, 0x2000) }
/// }
/// ```
///
/// ```compile_fail,E0061
/// use carrick_aarch64::foreign_mm::{ForeignMmBrand, MmRootRetirementProof};
/// fn forge<B: ForeignMmBrand>() -> MmRootRetirementProof<B> {
///     MmRootRetirementProof::mint((0x1000, 0x2000))
/// }
/// ```
///
/// ```compile_fail,E0277
/// use carrick_aarch64::foreign_mm::{ForeignMmBrand, MmRootRetirementProof};
/// mod carrier {
///     use super::*;
///     #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
///     pub enum Brand {}
///     pub struct Seal(());
///     // SAFETY: `Seal` is private to `carrier` and non-`Default`.
///     unsafe impl ForeignMmBrand for Brand {
///         type Seal = Seal;
///     }
///     pub fn accept(_: MmRootRetirementProof<Brand>) {}
/// }
/// fn forge<B: ForeignMmBrand>() -> MmRootRetirementProof<B>
/// where
///     B::Seal: Default,
/// {
///     let seal = B::Seal::default();
///     MmRootRetirementProof::mint(&seal, (0x1000, 0x2000))
/// }
/// fn run() {
///     carrier::accept(forge());
/// }
/// ```
///
/// Safe code in an external crate cannot define its own brand and mint a
/// [`carrick_core::mm::retirement::TerminalRootProof`] without writing
/// `unsafe`:
///
/// ```compile_fail,E0200
/// use carrick_aarch64::foreign_mm::{ForeignMmBrand, MmRootRetirementProof};
/// use carrick_core::mm::retirement::TerminalRootProof;
/// #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
/// enum ForgedBrand {}
/// struct ForgedSeal;
/// impl ForeignMmBrand for ForgedBrand {
///     type Seal = ForgedSeal;
/// }
/// fn forge() -> impl TerminalRootProof {
///     MmRootRetirementProof::<ForgedBrand>::mint(&ForgedSeal, (0x1000, 0x2000))
/// }
/// ```
pub struct MmRootRetirementProof<B: ForeignMmBrand> {
    root_slot: (u64, u64),
    _brand: PhantomData<fn() -> B>,
}

impl<B: ForeignMmBrand> fmt::Debug for MmRootRetirementProof<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HvpatchMmRootRetirementProof")
            .field("root_slot", &self.root_slot)
            .finish()
    }
}

impl<B: ForeignMmBrand> MmRootRetirementProof<B> {
    /// Mint a terminal root-slot retirement proof under the carrier's seal.
    ///
    /// Callers must only mint this after exact stage-2 terminal custody for
    /// `root_slot` has completed.
    pub fn mint(_seal: &B::Seal, root_slot: (u64, u64)) -> Self {
        Self {
            root_slot,
            _brand: PhantomData,
        }
    }

    pub fn root_slot_base(&self) -> u64 {
        self.root_slot.0
    }

    pub fn root_slot_size(&self) -> u64 {
        self.root_slot.1
    }
}

// SAFETY: `ForeignMmBrand` is an `unsafe trait` whose safety contract requires
// `B::Seal` to be unforgeable outside the owning carrier crate and requires the
// carrier to mint `MmRootRetirementProof<B>` only after exact stage-2 terminal
// custody (including every pin) for `root_slot` has completed.
unsafe impl<B: ForeignMmBrand> carrick_core::mm::retirement::TerminalRootProof
    for MmRootRetirementProof<B>
{
    fn base(&self) -> u64 {
        self.root_slot_base()
    }
    fn size(&self) -> u64 {
        self.root_slot_size()
    }
}

/// How binding a stage-1 authority to its live backing treats the manager.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiveBackingBinding {
    /// The manager becomes live on the resolver at once (exec and fork
    /// children, whose tables and arenas are published before binding).
    Immediate,
    /// The resolver is recorded but the manager stays the host's owned copy
    /// until a guest lane selection makes it live: the initial process
    /// carves its mmap arena and apertures with host edits that allocate
    /// extension arenas the resolver cannot yet resolve, and the host lane
    /// keeps editing that copy for the process's whole life.
    Deferred,
}

/// A pinned host backing owner whose pointer remains valid for `0..self.len()`
/// while live (`generation() != 0 && !is_retired()`).
///
/// # Safety
/// Implementations must guarantee that whenever `self.generation() != 0` and
/// `!self.is_retired()`, `self.ptr()` points to at least `self.len()` bytes of
/// readable host memory for the lifetime of the borrow.
pub unsafe trait PinnedPhysicalOwner {
    fn ptr(&self) -> *mut u8;
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn generation(&self) -> u64;
    fn is_retired(&self) -> bool;

    fn ptr_for_offset(&self, offset: usize, requested_len: usize) -> Option<*mut u8> {
        if self.generation() == 0 || self.is_retired() {
            return None;
        }
        if offset.checked_add(requested_len)? > self.len() {
            return None;
        }
        let ptr = self.ptr();
        if !(ptr as usize + offset).is_multiple_of(8) {
            return None;
        }
        Some(unsafe { ptr.add(offset) })
    }
}

/// One retained `(ipa, len)` extent paired with its pinned physical owner.
///
/// ```compile_fail,E0451
/// use carrick_aarch64::foreign_mm::{ForeignMmBrand, RetainedForeignExtent};
/// fn forge<B: ForeignMmBrand, O>(owner: O) -> RetainedForeignExtent<B, O> {
///     RetainedForeignExtent { key: (0, 0), owner }
/// }
/// ```
///
/// ```compile_fail,E0061
/// use carrick_aarch64::foreign_mm::{ForeignMmBrand, RetainedForeignExtent};
/// fn forge<B: ForeignMmBrand, O>(owner: O) -> RetainedForeignExtent<B, O> {
///     RetainedForeignExtent::new((0, 0), owner)
/// }
/// ```
pub struct RetainedForeignExtent<B: ForeignMmBrand, O> {
    key: (u64, u64),
    owner: O,
    _brand: PhantomData<fn() -> B>,
}

impl<B: ForeignMmBrand, O: fmt::Debug> fmt::Debug for RetainedForeignExtent<B, O> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RetainedForeignExtent")
            .field("key", &self.key)
            .field("owner", &self.owner)
            .finish()
    }
}

impl<B: ForeignMmBrand, O> RetainedForeignExtent<B, O> {
    pub fn new(_seal: &B::Seal, key: (u64, u64), owner: O) -> Self {
        Self {
            key,
            owner,
            _brand: PhantomData,
        }
    }

    pub fn key(&self) -> (u64, u64) {
        self.key
    }

    pub fn owner(&self) -> &O {
        &self.owner
    }
}

/// Retained pinned physical backing extents for a foreign-MM read lease.
///
/// ```compile_fail,E0451
/// use carrick_aarch64::foreign_mm::{ForeignMmBrand, RetainedForeignMmBacking};
/// fn forge<B: ForeignMmBrand, O>() -> RetainedForeignMmBacking<B, O> {
///     RetainedForeignMmBacking { extents: Vec::new() }
/// }
/// ```
///
/// ```compile_fail,E0061
/// use carrick_aarch64::foreign_mm::{ForeignMmBrand, RetainedForeignMmBacking};
/// fn forge<B: ForeignMmBrand, O>(b: &mut RetainedForeignMmBacking<B, O>) {
///     b.clear();
/// }
/// ```
pub struct RetainedForeignMmBacking<B: ForeignMmBrand, O> {
    extents: Vec<RetainedForeignExtent<B, O>>,
}

impl<B: ForeignMmBrand, O: fmt::Debug> fmt::Debug for RetainedForeignMmBacking<B, O> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RetainedForeignMmBacking")
            .field("extents", &self.extents)
            .finish()
    }
}

impl<B: ForeignMmBrand, O> RetainedForeignMmBacking<B, O> {
    pub fn new(_seal: &B::Seal, extents: Vec<RetainedForeignExtent<B, O>>) -> Self {
        Self { extents }
    }

    pub fn push(&mut self, _seal: &B::Seal, extent: RetainedForeignExtent<B, O>) {
        self.extents.push(extent);
    }

    pub fn reserve(&mut self, _seal: &B::Seal, additional: usize) {
        self.extents.reserve(additional);
    }

    pub fn clear(&mut self, _seal: &B::Seal) {
        self.extents.clear();
    }

    pub fn extents(&self) -> &[RetainedForeignExtent<B, O>] {
        &self.extents
    }

    pub fn extent_for(
        &self,
        ipa: u64,
        len: usize,
    ) -> Result<&RetainedForeignExtent<B, O>, carrick_hal::ForeignMmTransportError> {
        let end = ipa
            .checked_add(len as u64)
            .ok_or(carrick_hal::ForeignMmTransportError::OwnerStale)?;
        self.extents
            .iter()
            .find(|extent| extent.key.0 <= ipa && end <= extent.key.0.saturating_add(extent.key.1))
            .ok_or(carrick_hal::ForeignMmTransportError::OwnerStale)
    }

    #[allow(dead_code)]
    pub fn read_bytes(
        &self,
        physical_ipa: u64,
        offset: usize,
        buf: &mut [u8],
    ) -> Result<usize, TrapError>
    where
        O: PinnedPhysicalOwner,
    {
        let extent = self
            .extent_for(physical_ipa, buf.len())
            .map_err(|_| TrapError::Hypervisor("extent not retained".to_owned()))?;
        if offset
            .checked_add(buf.len())
            .is_some_and(|end| end <= extent.owner.len())
        {
            unsafe {
                let src = extent.owner.ptr().add(offset);
                std::ptr::copy_nonoverlapping(src, buf.as_mut_ptr(), buf.len());
            }
            Ok(buf.len())
        } else {
            Err(TrapError::Hypervisor("read_bytes out of bounds".to_owned()))
        }
    }
}

/// Copy `dst.len()` bytes from the retained pinned owner covering `ipa`,
/// returning the owner's authenticated generation counter.
pub fn copy_from_pinned_owner<B: ForeignMmBrand, O: PinnedPhysicalOwner>(
    backing: &RetainedForeignMmBacking<B, O>,
    ipa: u64,
    dst: &mut [u8],
) -> Result<carrick_hal::ForeignOwnerGeneration, carrick_hal::ForeignMmTransportError> {
    let extent = backing.extent_for(ipa, dst.len())?;
    let key = extent.key;
    let offset = ipa
        .checked_sub(key.0)
        .and_then(|offset| usize::try_from(offset).ok())
        .ok_or(carrick_hal::ForeignMmTransportError::OwnerStale)?;
    let owner = &extent.owner;
    let generation = owner.generation();
    if generation == 0
        || offset
            .checked_add(dst.len())
            .is_none_or(|end| end > owner.len())
    {
        return Err(carrick_hal::ForeignMmTransportError::OwnerStale);
    }
    unsafe {
        std::ptr::copy_nonoverlapping(owner.ptr().add(offset), dst.as_mut_ptr(), dst.len());
    }
    std::num::NonZeroU64::new(generation)
        .map(carrick_hal::ForeignOwnerGeneration::from_backend_counter)
        .ok_or(carrick_hal::ForeignMmTransportError::OwnerStale)
}

/// Walk a 4-level AArch64 (4 KiB granule) stage-1 page table rooted at
/// `stage1_root` through `backing`, recording each visited table owner's
/// generation in `owner_generations`.
pub fn foreign_stage1_translate<B: ForeignMmBrand, O: PinnedPhysicalOwner>(
    backing: &RetainedForeignMmBacking<B, O>,
    stage1_root: carrick_guest_mem::Gpa,
    va: carrick_guest_mem::GuestVa,
    owner_generations: &mut Vec<carrick_hal::ForeignOwnerGeneration>,
) -> Result<u64, carrick_hal::ForeignMmTransportError> {
    const VALID: u64 = 1;
    const TABLE_OR_PAGE: u64 = 2;
    const ADDRESS_MASK: u64 = 0x0000_ffff_ffff_f000;
    const SHIFTS: [u32; 4] = [39, 30, 21, 12];

    let mut table = stage1_root.raw();
    for (level, shift) in SHIFTS.into_iter().enumerate() {
        let index = (va.raw() >> shift) & 0x1ff;
        let descriptor_ipa = table
            .checked_add(index * 8)
            .ok_or(carrick_hal::ForeignMmTransportError::Translation(va))?;
        let mut bytes = [0_u8; 8];
        owner_generations.push(copy_from_pinned_owner(backing, descriptor_ipa, &mut bytes)?);
        let descriptor = u64::from_le_bytes(bytes);
        if descriptor & VALID == 0 {
            return Err(carrick_hal::ForeignMmTransportError::Translation(va));
        }
        if level == 3 {
            if descriptor & TABLE_OR_PAGE == 0 {
                return Err(carrick_hal::ForeignMmTransportError::Translation(va));
            }
            return Ok((descriptor & ADDRESS_MASK) | (va.raw() & 0xfff));
        }
        if descriptor & TABLE_OR_PAGE != 0 {
            table = descriptor & ADDRESS_MASK;
            continue;
        }
        let block_size = 1_u64 << shift;
        let output = descriptor & ADDRESS_MASK & !(block_size - 1);
        return Ok(output | (va.raw() & (block_size - 1)));
    }
    Err(carrick_hal::ForeignMmTransportError::Translation(va))
}

/// Receipt for a carrier-authenticated foreign-MM read.
///
/// ```compile_fail,E0451
/// use carrick_aarch64::foreign_mm::{
///     CarrierForeignMmReceipt, CarrierForeignMmSnapshot, ForeignMmBrand,
/// };
/// fn forge<B: ForeignMmBrand>(s: CarrierForeignMmSnapshot<B>) -> CarrierForeignMmReceipt<B> {
///     CarrierForeignMmReceipt {
///         snapshot: s,
///         bytes_read: 0,
///         owner_generations: Vec::new(),
///     }
/// }
/// ```
///
/// ```compile_fail,E0061
/// use carrick_aarch64::foreign_mm::{
///     CarrierForeignMmReceipt, CarrierForeignMmSnapshot, ForeignMmBrand,
/// };
/// fn forge<B: ForeignMmBrand>(s: CarrierForeignMmSnapshot<B>) -> CarrierForeignMmReceipt<B> {
///     CarrierForeignMmReceipt::new(s, 0, Vec::new())
/// }
/// ```
pub struct CarrierForeignMmReceipt<B: ForeignMmBrand> {
    snapshot: CarrierForeignMmSnapshot<B>,
    bytes_read: usize,
    owner_generations: Vec<carrick_hal::ForeignOwnerGeneration>,
}

impl<B: ForeignMmBrand> fmt::Debug for CarrierForeignMmReceipt<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CarrierForeignMmReceipt")
            .field("snapshot", &self.snapshot)
            .field("bytes_read", &self.bytes_read)
            .field("owner_generations", &self.owner_generations)
            .finish()
    }
}

impl<B: ForeignMmBrand> CarrierForeignMmReceipt<B> {
    pub fn new(
        _seal: &B::Seal,
        snapshot: CarrierForeignMmSnapshot<B>,
        bytes_read: usize,
        owner_generations: Vec<carrick_hal::ForeignOwnerGeneration>,
    ) -> Self {
        Self {
            snapshot,
            bytes_read,
            owner_generations,
        }
    }
}

impl<B: ForeignMmBrand> carrick_hal::ForeignMmReadReceipt for CarrierForeignMmReceipt<B> {
    fn bytes_read(&self) -> usize {
        self.bytes_read
    }

    fn owner_generations(&self) -> &[carrick_hal::ForeignOwnerGeneration] {
        &self.owner_generations
    }

    fn authenticates(&self, snapshot: &dyn carrick_hal::ForeignMmSnapshot) -> bool {
        self.snapshot.matches(snapshot)
    }
}

/// Owned fields used to construct a [`CarrierForeignCowReceipt`] under `&B::Seal`.
pub struct CarrierForeignCowReceiptParts<B: ForeignMmBrand> {
    pub snapshot: CarrierForeignMmSnapshot<B>,
    pub start: carrick_guest_mem::GuestVa,
    pub len: usize,
    pub mapping: carrick_hal::MappingId,
    pub frame: carrick_hal::FrameId,
    pub physical_base: carrick_guest_mem::Gpa,
    pub physical_len: u64,
    pub owner_generation: carrick_hal::ForeignOwnerGeneration,
    pub kernel_proof: carrick_hal::ForeignCowKernelProof,
}

/// Receipt for a carrier-authenticated foreign-MM COW publication.
///
/// ```compile_fail,E0061
/// use carrick_aarch64::foreign_mm::{
///     CarrierForeignCowReceipt, CarrierForeignCowReceiptParts, ForeignMmBrand,
/// };
/// fn forge<B: ForeignMmBrand>(
///     parts: CarrierForeignCowReceiptParts<B>,
/// ) -> CarrierForeignCowReceipt<B> {
///     CarrierForeignCowReceipt::from_parts(parts)
/// }
/// ```
pub struct CarrierForeignCowReceipt<B: ForeignMmBrand> {
    snapshot: CarrierForeignMmSnapshot<B>,
    start: carrick_guest_mem::GuestVa,
    len: usize,
    mapping: carrick_hal::MappingId,
    frame: carrick_hal::FrameId,
    physical_base: carrick_guest_mem::Gpa,
    physical_len: u64,
    owner_generation: carrick_hal::ForeignOwnerGeneration,
    kernel_proof: carrick_hal::ForeignCowKernelProof,
}

impl<B: ForeignMmBrand> fmt::Debug for CarrierForeignCowReceipt<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CarrierForeignCowReceipt")
            .field("snapshot", &self.snapshot)
            .field("start", &self.start)
            .field("len", &self.len)
            .field("mapping", &self.mapping)
            .field("frame", &self.frame)
            .field("physical_base", &self.physical_base)
            .field("physical_len", &self.physical_len)
            .field("owner_generation", &self.owner_generation)
            .field("kernel_proof", &self.kernel_proof)
            .finish()
    }
}

impl<B: ForeignMmBrand> CarrierForeignCowReceipt<B> {
    pub fn from_parts(_seal: &B::Seal, parts: CarrierForeignCowReceiptParts<B>) -> Self {
        Self {
            snapshot: parts.snapshot,
            start: parts.start,
            len: parts.len,
            mapping: parts.mapping,
            frame: parts.frame,
            physical_base: parts.physical_base,
            physical_len: parts.physical_len,
            owner_generation: parts.owner_generation,
            kernel_proof: parts.kernel_proof,
        }
    }

    pub fn snapshot(&self) -> &CarrierForeignMmSnapshot<B> {
        &self.snapshot
    }

    pub fn physical_base(&self) -> carrick_guest_mem::Gpa {
        self.physical_base
    }

    pub fn physical_len(&self) -> u64 {
        self.physical_len
    }

    pub fn owner_generation(&self) -> carrick_hal::ForeignOwnerGeneration {
        self.owner_generation
    }
}

impl<B: ForeignMmBrand> carrick_hal::ForeignCowReceipt for CarrierForeignCowReceipt<B> {
    fn mm(&self) -> carrick_hal::ForeignMmId {
        self.snapshot.mm
    }
    fn range_start(&self) -> carrick_guest_mem::GuestVa {
        self.start
    }
    fn range_len(&self) -> usize {
        self.len
    }
    fn backend_revision(&self) -> carrick_hal::ForeignBackendRevision {
        self.snapshot.backend_revision
    }
    fn vma_revision(&self) -> carrick_hal::ForeignVmaRevision {
        self.snapshot.vma_revision
    }
    fn frame_inventory_revision(&self) -> carrick_hal::ForeignFrameInventoryRevision {
        self.snapshot.frame_inventory_revision
    }
    fn mapping(&self) -> carrick_hal::MappingId {
        self.mapping
    }
    fn frame(&self) -> carrick_hal::FrameId {
        self.frame
    }
    fn physical_base(&self) -> carrick_guest_mem::Gpa {
        self.physical_base
    }
    fn physical_len(&self) -> u64 {
        self.physical_len
    }
    fn owner_generation(&self) -> carrick_hal::ForeignOwnerGeneration {
        self.owner_generation
    }
    fn kernel_proof(&self) -> &carrick_hal::ForeignCowKernelProof {
        &self.kernel_proof
    }
}

/// Owned fields used to construct a [`CarrierForeignWriteReceipt`] under `&B::Seal`.
pub struct CarrierForeignWriteReceiptParts<B: ForeignMmBrand> {
    pub snapshot: CarrierForeignMmSnapshot<B>,
    pub start: carrick_guest_mem::GuestVa,
    pub len: usize,
    pub mapping: carrick_hal::MappingId,
    pub frame: carrick_hal::FrameId,
    pub owner_generation: carrick_hal::ForeignOwnerGeneration,
    pub bytes_written: usize,
}

/// Receipt for a carrier-authenticated foreign-MM write.
///
/// ```compile_fail,E0061
/// use carrick_aarch64::foreign_mm::{
///     CarrierForeignWriteReceipt, CarrierForeignWriteReceiptParts, ForeignMmBrand,
/// };
/// fn forge<B: ForeignMmBrand>(
///     parts: CarrierForeignWriteReceiptParts<B>,
/// ) -> CarrierForeignWriteReceipt<B> {
///     CarrierForeignWriteReceipt::from_parts(parts)
/// }
/// ```
pub struct CarrierForeignWriteReceipt<B: ForeignMmBrand> {
    snapshot: CarrierForeignMmSnapshot<B>,
    start: carrick_guest_mem::GuestVa,
    len: usize,
    mapping: carrick_hal::MappingId,
    frame: carrick_hal::FrameId,
    owner_generation: carrick_hal::ForeignOwnerGeneration,
    bytes_written: usize,
}

impl<B: ForeignMmBrand> fmt::Debug for CarrierForeignWriteReceipt<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CarrierForeignWriteReceipt")
            .field("snapshot", &self.snapshot)
            .field("start", &self.start)
            .field("len", &self.len)
            .field("mapping", &self.mapping)
            .field("frame", &self.frame)
            .field("owner_generation", &self.owner_generation)
            .field("bytes_written", &self.bytes_written)
            .finish()
    }
}

impl<B: ForeignMmBrand> CarrierForeignWriteReceipt<B> {
    pub fn from_parts(_seal: &B::Seal, parts: CarrierForeignWriteReceiptParts<B>) -> Self {
        Self {
            snapshot: parts.snapshot,
            start: parts.start,
            len: parts.len,
            mapping: parts.mapping,
            frame: parts.frame,
            owner_generation: parts.owner_generation,
            bytes_written: parts.bytes_written,
        }
    }
}

impl<B: ForeignMmBrand> carrick_hal::ForeignMmWriteReceipt for CarrierForeignWriteReceipt<B> {
    fn mm(&self) -> carrick_hal::ForeignMmId {
        self.snapshot.mm
    }
    fn range_start(&self) -> carrick_guest_mem::GuestVa {
        self.start
    }
    fn range_len(&self) -> usize {
        self.len
    }
    fn bytes_written(&self) -> usize {
        self.bytes_written
    }
    fn backend_revision(&self) -> carrick_hal::ForeignBackendRevision {
        self.snapshot.backend_revision
    }
    fn vma_revision(&self) -> carrick_hal::ForeignVmaRevision {
        self.snapshot.vma_revision
    }
    fn frame_inventory_revision(&self) -> carrick_hal::ForeignFrameInventoryRevision {
        self.snapshot.frame_inventory_revision
    }
    fn mapping(&self) -> carrick_hal::MappingId {
        self.mapping
    }
    fn frame(&self) -> carrick_hal::FrameId {
        self.frame
    }
    fn owner_generation(&self) -> carrick_hal::ForeignOwnerGeneration {
        self.owner_generation
    }
}

/// Authenticated instruction-read receipt retaining physical code-content
/// observations across execution.
///
/// ```compile_fail,E0061
/// use carrick_aarch64::foreign_mm::{ForeignMmBrand, InstructionReceipt};
/// fn forge<B: ForeignMmBrand>(
///     read: Box<dyn carrick_hal::ForeignMmReadReceipt>,
/// ) -> InstructionReceipt<B> {
///     InstructionReceipt::new(read, Vec::new())
/// }
/// ```
pub struct InstructionReceipt<B: ForeignMmBrand> {
    read: Box<dyn ForeignMmReadReceipt>,
    content: Vec<ContentObservation>,
    _brand: PhantomData<fn() -> B>,
}

impl<B: ForeignMmBrand> fmt::Debug for InstructionReceipt<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstructionReceipt")
            .field("read", &self.read)
            .field("content", &self.content)
            .finish()
    }
}

impl<B: ForeignMmBrand> InstructionReceipt<B> {
    pub fn new(
        _seal: &B::Seal,
        read: Box<dyn ForeignMmReadReceipt>,
        content: Vec<ContentObservation>,
    ) -> Self {
        Self {
            read,
            content,
            _brand: PhantomData,
        }
    }
}

impl<B: ForeignMmBrand> ForeignMmReadReceipt for InstructionReceipt<B> {
    fn bytes_read(&self) -> usize {
        self.read.bytes_read()
    }
    fn owner_generations(&self) -> &[carrick_hal::ForeignOwnerGeneration] {
        self.read.owner_generations()
    }
    fn authenticates(&self, snapshot: &dyn ForeignMmSnapshot) -> bool {
        self.read.authenticates(snapshot)
    }
    fn begin_instruction_content(&mut self) -> Result<(), carrick_hal::ForeignMmTransportError> {
        for index in 0..self.content.len() {
            if self.content[index].begin_execution().is_err() {
                self.finish_instruction_content();
                return Err(carrick_hal::ForeignMmTransportError::Retry);
            }
        }
        Ok(())
    }
    fn finish_instruction_content(&mut self) {
        for observation in &mut self.content {
            observation.finish_execution();
        }
    }
    fn instruction_content_status(&self) -> ForeignInstructionContentStatus {
        if self.content.iter().all(ContentObservation::is_current) {
            ForeignInstructionContentStatus::UnchangedTrackedWrites
        } else {
            ForeignInstructionContentStatus::Changed
        }
    }
}

/// Check whether `authority`'s live snapshot still matches `expected` before
/// `deadline`.
pub fn live_snapshot_matches<B: ForeignMmBrand>(
    authority: &dyn carrick_hal::ForeignMmLiveAuthority,
    expected: &CarrierForeignMmSnapshot<B>,
    deadline: std::time::Instant,
) -> Result<bool, carrick_hal::ForeignMmTransportError> {
    if std::time::Instant::now() >= deadline {
        return Err(carrick_hal::ForeignMmTransportError::TimedOut);
    }
    let observed = authority.snapshot(deadline)?;
    Ok(expected.matches(observed.as_ref()))
}

/// Neutral per-MM access state shared across AArch64 carriers.
///
/// Holds the carrier-independent MM identity, stage-1 authority, user-memory
/// protection authority, deferred-anonymous binding, live resolver, table-arena
/// publisher, and mutation/settlement locks. Custody-bound fields (stage-2
/// frame inventory, structural owners, root stage-2 authority) remain in the
/// carrier wrapper until the carrier VM-handle trait lands.
///
/// Every constructor and mutator requires `&B::Seal`:
///
/// ```compile_fail,E0451
/// use carrick_aarch64::foreign_mm::{ForeignMmBrand, LiveBackingBinding, MmAccessCore};
/// fn forge<B: ForeignMmBrand>(
///     page_tables: carrick_aarch64::Stage1Authority,
///     protections: carrick_guest_mem::UserMemoryAuthority,
/// ) -> MmAccessCore<B> {
///     MmAccessCore {
///         deferred_anonymous: parking_lot::RwLock::new(None),
///         identity: parking_lot::RwLock::new(None),
///         backing_binding: LiveBackingBinding::Immediate,
///         live_resolver: parking_lot::RwLock::new(None),
///         arena_publisher: parking_lot::RwLock::new(None),
///         page_tables: parking_lot::RwLock::new(page_tables),
///         protections,
///         mutation_coordinator: parking_lot::Mutex::new(()),
///         cow_rollback_scratch: parking_lot::Mutex::new(None),
///         guest_cow_settlement: parking_lot::Mutex::new(()),
///         guest_cow_batch: core::sync::atomic::AtomicUsize::new(1),
///     }
/// }
/// ```
///
/// ```compile_fail,E0061
/// use carrick_aarch64::foreign_mm::{ForeignMmBrand, LiveBackingBinding, MmAccessCore};
/// fn forge<B: ForeignMmBrand>(
///     page_tables: carrick_aarch64::Stage1Authority,
///     protections: carrick_guest_mem::UserMemoryAuthority,
/// ) -> MmAccessCore<B> {
///     MmAccessCore::new(page_tables, protections, LiveBackingBinding::Immediate, 1)
/// }
/// ```
///
/// ```compile_fail,E0616
/// use carrick_aarch64::foreign_mm::{ForeignMmBrand, MmAccessCore};
/// fn tamper<B: ForeignMmBrand>(core: &MmAccessCore<B>) {
///     let _ = core.identity.write();
/// }
/// ```
///
/// Authority-deriving reads also require `&B::Seal`:
///
/// ```compile_fail,E0061
/// use carrick_aarch64::foreign_mm::{ForeignMmBrand, MmAccessCore};
/// fn leak_stage1<B: ForeignMmBrand>(core: &MmAccessCore<B>) -> carrick_aarch64::Stage1Authority {
///     core.page_tables_authority()
/// }
/// ```
///
/// ```compile_fail,E0061
/// use carrick_aarch64::foreign_mm::{ForeignMmBrand, MmAccessCore};
/// fn leak_protections<B: ForeignMmBrand>(
///     core: &MmAccessCore<B>,
/// ) -> &carrick_guest_mem::UserMemoryAuthority {
///     core.protections()
/// }
/// ```
pub struct MmAccessCore<B: ForeignMmBrand> {
    deferred_anonymous: RwLock<
        Option<(
            carrick_hal::ForeignMmId,
            Arc<carrick_guest_mem::DeferredAnonymousState>,
        )>,
    >,
    identity: RwLock<Option<(carrick_hal::ForeignMmId, CarrierForeignMmBinding<B>)>>,
    /// How binding a stage-1 authority to the live backing treats its manager.
    backing_binding: LiveBackingBinding,
    live_resolver:
        RwLock<Option<Arc<dyn carrick_mmu_core::aarch64::HostArenaResolver + Send + Sync>>>,
    /// Installed on every stage-1 authority bound to this state's backing.
    arena_publisher: RwLock<Option<Arc<dyn crate::stage1_authority::TableArenaPublisher>>>,
    page_tables: RwLock<crate::Stage1Authority>,
    protections: carrick_guest_mem::UserMemoryAuthority,
    mutation_coordinator: Mutex<()>,
    cow_rollback_scratch: Mutex<Option<carrick_mmu_core::aarch64::PageTableManager>>,
    /// Serializes settlement of this MM's guest COW completions: two host
    /// exclusions of the MM (a pause and a mutation guard) may overlap.
    guest_cow_settlement: Mutex<()>,
    /// Grants the next empty-pool refill provisions for this MM.
    guest_cow_batch: AtomicUsize,
    /// Host-only unit tests have no EL1 region; they supply its slots here.
    #[cfg(any(test, feature = "test-support"))]
    test_descriptor_slots: Mutex<Option<&'static carrick_el1_abi::DescriptorTxnSlots>>,
}

impl<B: ForeignMmBrand> MmAccessCore<B> {
    /// Construct a new neutral MM access core under the carrier's seal.
    pub fn new(
        _seal: &B::Seal,
        page_tables: crate::Stage1Authority,
        protections: carrick_guest_mem::UserMemoryAuthority,
        backing_binding: LiveBackingBinding,
        initial_guest_cow_batch: usize,
    ) -> Self {
        Self {
            deferred_anonymous: RwLock::new(None),
            identity: RwLock::new(None),
            backing_binding,
            live_resolver: RwLock::new(None),
            arena_publisher: RwLock::new(None),
            page_tables: RwLock::new(page_tables),
            protections,
            mutation_coordinator: Mutex::new(()),
            cow_rollback_scratch: Mutex::new(None),
            guest_cow_settlement: Mutex::new(()),
            guest_cow_batch: AtomicUsize::new(initial_guest_cow_batch),
            #[cfg(any(test, feature = "test-support"))]
            test_descriptor_slots: Mutex::new(None),
        }
    }

    /// The EL1 region's descriptor-transaction slots this MM's guest
    /// publications are submitted through.
    pub fn descriptor_txn_slots(&self) -> Option<&'static carrick_el1_abi::DescriptorTxnSlots> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(slots) = *self.test_descriptor_slots.lock() {
            return Some(slots);
        }
        carrick_el1_abi::descriptor_txn_slots_host()
    }

    /// Carrier-sealed clone of this MM's live stage-1 authority handle.
    pub fn page_tables_authority(&self, _seal: &B::Seal) -> crate::Stage1Authority {
        self.page_tables.read().clone()
    }

    /// Carrier-sealed access to this MM's user-memory protection authority.
    pub fn protections(&self, _seal: &B::Seal) -> &carrick_guest_mem::UserMemoryAuthority {
        &self.protections
    }

    /// Carrier-sealed access to the identity lock.
    pub fn identity_lock(
        &self,
        _seal: &B::Seal,
    ) -> &RwLock<Option<(carrick_hal::ForeignMmId, CarrierForeignMmBinding<B>)>> {
        &self.identity
    }

    /// Carrier-sealed access to the stage-1 authority lock.
    pub fn page_tables_lock(&self, _seal: &B::Seal) -> &RwLock<crate::Stage1Authority> {
        &self.page_tables
    }

    /// Carrier-sealed access to the deferred-anonymous state lock.
    pub fn deferred_anonymous_lock(
        &self,
        _seal: &B::Seal,
    ) -> &RwLock<
        Option<(
            carrick_hal::ForeignMmId,
            Arc<carrick_guest_mem::DeferredAnonymousState>,
        )>,
    > {
        &self.deferred_anonymous
    }

    /// Carrier-sealed access to the live resolver lock.
    pub fn live_resolver_lock(
        &self,
        _seal: &B::Seal,
    ) -> &RwLock<Option<Arc<dyn carrick_mmu_core::aarch64::HostArenaResolver + Send + Sync>>> {
        &self.live_resolver
    }

    /// Carrier-sealed access to the mutation coordinator lock.
    pub fn mutation_coordinator(&self, _seal: &B::Seal) -> &Mutex<()> {
        &self.mutation_coordinator
    }

    /// Carrier-sealed access to the COW rollback scratch lock.
    pub fn cow_rollback_scratch(
        &self,
        _seal: &B::Seal,
    ) -> &Mutex<Option<carrick_mmu_core::aarch64::PageTableManager>> {
        &self.cow_rollback_scratch
    }

    /// Carrier-sealed access to the guest-COW settlement lock.
    pub fn guest_cow_settlement(&self, _seal: &B::Seal) -> &Mutex<()> {
        &self.guest_cow_settlement
    }

    /// Carrier-sealed access to the guest-COW refill batch counter.
    pub fn guest_cow_batch(&self, _seal: &B::Seal) -> &AtomicUsize {
        &self.guest_cow_batch
    }

    /// Carrier-sealed access to the test descriptor-transaction slots override.
    #[cfg(any(test, feature = "test-support"))]
    pub fn test_descriptor_slots_lock(
        &self,
        _seal: &B::Seal,
    ) -> &Mutex<Option<&'static carrick_el1_abi::DescriptorTxnSlots>> {
        &self.test_descriptor_slots
    }

    /// Carrier-sealed access to the table-arena publisher lock.
    pub fn arena_publisher_lock(
        &self,
        _seal: &B::Seal,
    ) -> &RwLock<Option<Arc<dyn crate::stage1_authority::TableArenaPublisher>>> {
        &self.arena_publisher
    }

    /// Install the table-arena publisher used when binding stage-1 authorities.
    pub fn set_arena_publisher(
        &self,
        _seal: &B::Seal,
        publisher: Arc<dyn crate::stage1_authority::TableArenaPublisher>,
    ) {
        *self.arena_publisher.write() = Some(publisher);
    }

    /// Install the MM identity and revisit any pending live-backing promotion.
    /// Returns `true` if a deferred guest-lane promotion completed.
    pub fn install_identity(
        &self,
        _seal: &B::Seal,
        mm: carrick_hal::ForeignMmId,
        binding: CarrierForeignMmBinding<B>,
    ) -> bool {
        *self.identity.write() = Some((mm, binding));
        // The initial runner may have recorded backing before the kernel
        // publishes its exact MM identity. Revisit only the same pending
        // admission once both are present.
        if let Some(resolver) = self.live_resolver.read().clone() {
            let authority = self.page_tables.read().clone();
            // SAFETY: this resolver was authenticated at installation.
            return unsafe { self.bind_backing(&authority, resolver) };
        }
        false
    }

    /// Install an authenticated live resolver and bind the current stage-1
    /// authority. Returns `true` if a deferred guest-lane promotion completed.
    pub fn set_live_resolver(
        &self,
        _seal: &B::Seal,
        resolver: Arc<dyn carrick_mmu_core::aarch64::HostArenaResolver + Send + Sync>,
    ) -> bool {
        *self.live_resolver.write() = Some(Arc::clone(&resolver));
        // SAFETY: `resolver` is authenticated by the caller/live state.
        unsafe { self.bind_backing(&self.page_tables.read(), resolver) }
    }

    /// Bind `authority` to the live backing as [`LiveBackingBinding`] says.
    ///
    /// # Safety
    /// `resolver` must be authenticated for `authority`'s arenas.
    unsafe fn bind_backing(
        &self,
        authority: &crate::Stage1Authority,
        resolver: Arc<dyn carrick_mmu_core::aarch64::HostArenaResolver + Send + Sync>,
    ) -> bool {
        if let Some(publisher) = self.arena_publisher.read().clone() {
            authority.set_arena_publisher(publisher);
        }
        // A pending descriptor selection has no authority to publish until
        // this state names the exact MM and live root the owner admitted.
        let pending = self.protections.pending_owner();
        let exact = pending.is_some_and(|handle| {
            self.identity.read().as_ref().is_some_and(|(mm, binding)| {
                mm.raw_for_probe() == handle.mm().raw()
                    && authority.root_base() == Some(binding.stage1_root.raw())
            })
        });
        if let Some(handle) = pending.filter(|_| exact) {
            let promoted = self.protections.promote_pending_with(handle, || {
                match self.backing_binding {
                    // SAFETY: forwarded authenticated resolver contract.
                    LiveBackingBinding::Immediate => unsafe {
                        authority.bind_live_backing(Arc::clone(&resolver))
                    },
                    LiveBackingBinding::Deferred if authority.is_none() => false,
                    // SAFETY: forwarded authenticated resolver contract.
                    LiveBackingBinding::Deferred => unsafe {
                        authority.record_live_backing(Arc::clone(&resolver))
                    },
                }
            });
            if let Ok(promoted) = promoted {
                return promoted;
            }
        }
        match self.backing_binding {
            // SAFETY: forwarded authenticated resolver contract.
            LiveBackingBinding::Immediate => unsafe {
                authority.bind_live_backing_without_promotion(resolver);
            },
            // A placeholder manager must not become live through a copied
            // predecessor; the real authority is bound later.
            LiveBackingBinding::Deferred if authority.is_none() => {}
            // SAFETY: forwarded authenticated resolver contract.
            LiveBackingBinding::Deferred => unsafe {
                authority.record_live_backing_without_promotion(resolver);
            },
        }
        false
    }

    /// Authenticate and bind the first-load owner backing against the closed
    /// portal root token.
    pub fn prepare_first_load_owner_backing(
        &self,
        _seal: &B::Seal,
        authority: &crate::Stage1Authority,
        protections: &carrick_guest_mem::UserMemoryAuthority,
        token: carrick_el1_abi::PortalClosedRootBind,
    ) -> Result<(), TrapError> {
        let root = token.ttbr0() & 0x0000_ffff_ffff_f000;
        let identity = *self.identity.read();
        let Some((mm, binding)) = identity else {
            return Err(TrapError::Hypervisor(
                "first-load backing has no published MM identity".into(),
            ));
        };
        if mm.raw_for_probe() != token.mm().raw() {
            return Err(TrapError::Hypervisor(
                "first-load backing MM generation differs from closed root".into(),
            ));
        }
        if u64::from(binding.asid.raw_for_probe()) != token.ttbr0() >> 48 {
            return Err(TrapError::Hypervisor(
                "first-load backing ASID differs from closed root".into(),
            ));
        }
        if binding.stage1_root.raw() != root {
            return Err(TrapError::Hypervisor(
                "first-load backing stage-1 root differs from closed root".into(),
            ));
        }
        if authority.root_base() != Some(root) {
            return Err(TrapError::Hypervisor(
                "first-load stage-1 authority names another root".into(),
            ));
        }
        if !self
            .page_tables_authority(_seal)
            .shares_exact_authority(authority)
        {
            return Err(TrapError::Hypervisor(
                "first-load backend and engine stage-1 authorities differ".into(),
            ));
        }
        if !self.protections.same_authority(protections) {
            return Err(TrapError::Hypervisor(
                "first-load backend and engine user-memory authorities differ".into(),
            ));
        }
        let resolver = self.live_resolver.read().clone().ok_or_else(|| {
            TrapError::Hypervisor("first-load backing has no retained live resolver".into())
        })?;
        match self.backing_binding {
            // SAFETY: the stored resolver was authenticated for this exact
            // state, and the MM/root/authority identity was checked above.
            LiveBackingBinding::Immediate => unsafe {
                authority.bind_live_backing_without_promotion(resolver);
            },
            // Keep the initial owned image until the guarded owner selection
            // makes it live. This is the existing deferred binding policy.
            // SAFETY: same authenticated resolver and exact authority.
            LiveBackingBinding::Deferred => unsafe {
                authority.record_live_backing_without_promotion(resolver);
            },
        }
        Ok(())
    }

    /// Replace this MM's stage-1 authority, adopting an unshared predecessor
    /// and rebinding the live resolver if installed. Returns
    /// `(previous, promoted_if_resolver_present)`, where `Some(promoted)`
    /// indicates a live resolver was installed at bind time and whether it
    /// completed a deferred guest-lane promotion.
    pub fn bind_page_tables_authority(
        &self,
        _seal: &B::Seal,
        page_tables: crate::Stage1Authority,
    ) -> (crate::Stage1Authority, Option<bool>) {
        let previous = {
            let mut slot = self.page_tables.write();
            std::mem::replace(&mut *slot, page_tables.clone())
        };
        page_tables.adopt_unshared_predecessor(&previous);
        let promoted = self.live_resolver.read().as_ref().map(|resolver| {
            // SAFETY: `resolver` was authenticated when stored in `self.live_resolver`.
            unsafe { self.bind_backing(&page_tables, Arc::clone(resolver)) }
        });
        (previous, promoted)
    }

    /// Register the deferred-anonymous state for `identity`, failing fatally if
    /// the MM identity is zero or rebound to a different MM/authority while live.
    pub fn register_deferred_anonymous(
        &self,
        _seal: &B::Seal,
        identity: &carrick_hal::FrameCowIdentity,
        state: Arc<carrick_guest_mem::DeferredAnonymousState>,
    ) {
        let mm = carrick_hal::ForeignMmId::from_kernel_allocation(
            std::num::NonZeroU64::new(identity.mm).unwrap_or_else(|| {
                carrick_fatal!(
                    "hvpatch::deferred_materialization_binding",
                    "COW runtime binding supplied zero MM identity: asid={} tid={}",
                    identity.asid,
                    identity.linux_tid
                );
            }),
        );
        let mut slot = self.deferred_anonymous.write();
        if slot
            .as_ref()
            .is_some_and(|(old_mm, old_state)| *old_mm != mm || !Arc::ptr_eq(old_state, &state))
        {
            carrick_fatal!(
                "hvpatch::deferred_materialization_binding",
                "MM access state rebound to different MM or authority while prior binding live: mm={:?} asid={}",
                mm,
                identity.asid
            );
        }
        *slot = Some((mm, state));
    }

    /// Rollback cannot return an ordinary guest error with modified descriptors
    /// still pointing at the replacement owner that error cleanup will retire.
    /// Preserve the recovery image for diagnostics and stop the carrier if its
    /// already-retained table backing cannot be restored.
    pub fn finish_foreign_cow_restore(
        &self,
        _seal: &B::Seal,
        restored: Result<
            Option<carrick_mmu_core::aarch64::PageTableManager>,
            carrick_mmu_core::aarch64::PageTableError,
        >,
        preimage: &mut Option<carrick_mmu_core::aarch64::PageTableManager>,
        site: u32,
    ) -> Option<carrick_mmu_core::aarch64::PageTableManager> {
        match restored {
            Ok(recycled) => recycled,
            Err(error) => {
                *self.cow_rollback_scratch.lock() = preimage.take();
                carrick_fatal!(
                    "hvpatch::mm_authority",
                    "foreign COW rollback could not restore retained stage-1 backing at site {site}: {error}"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use carrick_core::mm::retirement::TerminalRootProof;
    use carrick_guest_mem::{Gpa, GuestVa};
    use carrick_hal::{
        ForeignAsid, ForeignBackendRevision, ForeignExecutableRange, ForeignFrameInventoryRevision,
        ForeignMmBinding, ForeignMmId, ForeignMmTransportError, ForeignReadableRange,
        ForeignVmaRevision, MappingId,
    };
    use std::num::{NonZeroU16, NonZeroU64};

    #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
    enum TestBrand {}

    struct TestSeal(());
    const TEST_SEAL: TestSeal = TestSeal(());

    // SAFETY: unit-test-only brand; `TestSeal` is private to this test module.
    unsafe impl ForeignMmBrand for TestBrand {
        type Seal = TestSeal;
    }

    struct OwnedBufferOwner {
        buf: Box<[u8]>,
        generation: u64,
        retired: bool,
    }

    impl OwnedBufferOwner {
        fn new(size: usize, generation: u64) -> Self {
            Self {
                buf: vec![0u8; size].into_boxed_slice(),
                generation,
                retired: false,
            }
        }

        fn write_u64(&mut self, offset: usize, value: u64) {
            self.buf[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
    }

    // SAFETY: `self.buf` stays pinned at a fixed heap address for the lifetime of `self`.
    unsafe impl PinnedPhysicalOwner for OwnedBufferOwner {
        fn ptr(&self) -> *mut u8 {
            self.buf.as_ptr() as *mut u8
        }
        fn len(&self) -> usize {
            self.buf.len()
        }
        fn generation(&self) -> u64 {
            self.generation
        }
        fn is_retired(&self) -> bool {
            self.retired
        }
    }

    #[test]
    fn foreign_stage1_translate_walks_l3_page_and_l2_block_and_records_generations() {
        // Use asymmetric high-bit addresses (bit 47/40/30/21/12 set) so truncation
        // or wrong shift masks fail immediately.
        let va = GuestVa::new(0x0000_ab42_8040_3abc);
        let l0_idx = ((va.raw() >> 39) & 0x1ff) as usize;
        let l1_idx = ((va.raw() >> 30) & 0x1ff) as usize;
        let l2_idx = ((va.raw() >> 21) & 0x1ff) as usize;
        let l3_idx = ((va.raw() >> 12) & 0x1ff) as usize;

        let l0_ipa = 0x0000_0040_1000_0000_u64;
        let l1_ipa = 0x0000_0040_1000_4000_u64;
        let l2_ipa = 0x0000_0040_1000_8000_u64;
        let l3_ipa = 0x0000_0040_1000_c000_u64;
        let leaf_ipa = 0x0000_0055_cafe_9000_u64;

        let mut l0 = OwnedBufferOwner::new(0x1000, 11);
        let mut l1 = OwnedBufferOwner::new(0x1000, 22);
        let mut l2 = OwnedBufferOwner::new(0x1000, 33);
        let mut l3 = OwnedBufferOwner::new(0x1000, 44);
        l0.write_u64(l0_idx * 8, l1_ipa | 0b11);
        l1.write_u64(l1_idx * 8, l2_ipa | 0b11);
        l2.write_u64(l2_idx * 8, l3_ipa | 0b11);
        l3.write_u64(l3_idx * 8, leaf_ipa | 0b11);

        // Also install an L2 2 MiB block entry at a distinct VA.
        let block_va = GuestVa::new(0x0000_ab42_8060_7654);
        let block_l2_idx = ((block_va.raw() >> 21) & 0x1ff) as usize;
        assert_ne!(block_l2_idx, l2_idx);
        let block_base = 0x0000_0066_0020_0000_u64;
        l2.write_u64(block_l2_idx * 8, block_base | 0b01); // valid block, bit 1 clear

        let backing = RetainedForeignMmBacking::<TestBrand, OwnedBufferOwner>::new(
            &TEST_SEAL,
            vec![
                RetainedForeignExtent::new(&TEST_SEAL, (l0_ipa, 0x1000), l0),
                RetainedForeignExtent::new(&TEST_SEAL, (l1_ipa, 0x1000), l1),
                RetainedForeignExtent::new(&TEST_SEAL, (l2_ipa, 0x1000), l2),
                RetainedForeignExtent::new(&TEST_SEAL, (l3_ipa, 0x1000), l3),
            ],
        );

        let mut gens = Vec::new();
        let pa = foreign_stage1_translate(&backing, Gpa::new(l0_ipa), va, &mut gens)
            .expect("4-level page walk succeeds");
        assert_eq!(pa, leaf_ipa | 0xabc);
        assert_eq!(
            gens.iter().map(|g| g.raw_for_probe()).collect::<Vec<_>>(),
            vec![11, 22, 33, 44]
        );

        gens.clear();
        let block_pa = foreign_stage1_translate(&backing, Gpa::new(l0_ipa), block_va, &mut gens)
            .expect("L2 2 MiB block walk succeeds");
        assert_eq!(block_pa, block_base | (block_va.raw() & 0x1f_ffff));
        assert_eq!(
            gens.iter().map(|g| g.raw_for_probe()).collect::<Vec<_>>(),
            vec![11, 22, 33]
        );

        // An unmapped VA returns Translation(va).
        let unmapped_va = GuestVa::new(0x0000_ab42_8080_0000);
        gens.clear();
        assert_eq!(
            foreign_stage1_translate(&backing, Gpa::new(l0_ipa), unmapped_va, &mut gens),
            Err(ForeignMmTransportError::Translation(unmapped_va))
        );
    }

    #[test]
    fn copy_from_pinned_owner_rejects_zero_generation_and_copies_live_bytes() {
        let mut live = OwnedBufferOwner::new(0x1000, 77);
        live.buf[0x20..0x28].copy_from_slice(&0xdead_beef_cafe_babe_u64.to_le_bytes());
        let zero_gen = OwnedBufferOwner::new(0x1000, 0);

        let backing = RetainedForeignMmBacking::<TestBrand, OwnedBufferOwner>::new(
            &TEST_SEAL,
            vec![
                RetainedForeignExtent::new(&TEST_SEAL, (0x2000_0000, 0x1000), live),
                RetainedForeignExtent::new(&TEST_SEAL, (0x2000_4000, 0x1000), zero_gen),
            ],
        );

        let mut out = [0u8; 8];
        let generation =
            copy_from_pinned_owner(&backing, 0x2000_0020, &mut out).expect("live copy");
        assert_eq!(generation.raw_for_probe(), 77);
        assert_eq!(u64::from_le_bytes(out), 0xdead_beef_cafe_babe);

        assert_eq!(
            copy_from_pinned_owner(&backing, 0x2000_4000, &mut out),
            Err(ForeignMmTransportError::OwnerStale)
        );
    }

    #[test]
    fn snapshot_readable_and_deferred_backing_remaining_preserve_exec_separation() {
        let asid = ForeignAsid::from_kernel_allocation(NonZeroU16::new(7).unwrap());
        let binding =
            CarrierForeignMmBinding::<TestBrand>::new(&TEST_SEAL, asid, Gpa::new(0x1_0000_0000));
        let snap = CarrierForeignMmSnapshot::from_parts(
            &TEST_SEAL,
            CarrierForeignMmSnapshotParts {
                mm: ForeignMmId::from_kernel_allocation(NonZeroU64::new(9).unwrap()),
                binding,
                backend_revision: ForeignBackendRevision::from_authority_raw(3),
                vma_revision: ForeignVmaRevision::from_authority_raw(4),
                frame_inventory_revision: ForeignFrameInventoryRevision::from_authority_raw(5),
                mapping_ids: vec![MappingId::from_kernel_allocation(
                    NonZeroU64::new(1).unwrap(),
                )],
                executable_ranges: vec![
                    ForeignExecutableRange::from_kernel_projection(
                        GuestVa::new(0x4000_0000),
                        GuestVa::new(0x4000_4000),
                    )
                    .unwrap(),
                ],
                readable_ranges: vec![
                    ForeignReadableRange::from_kernel_projection(
                        GuestVa::new(0x5000_0000),
                        GuestVa::new(0x5000_2000),
                    )
                    .unwrap(),
                ],
            },
        );

        assert!(snap.is_readable(GuestVa::new(0x5000_0100)));
        assert_eq!(
            snap.deferred_backing_remaining(GuestVa::new(0x5000_0100)),
            Some(0x1f00)
        );
        // Execute-only range resolves backing for instruction fetches, but is NEVER readable.
        assert!(!snap.is_readable(GuestVa::new(0x4000_1000)));
        assert_eq!(
            snap.deferred_backing_remaining(GuestVa::new(0x4000_1000)),
            Some(0x3000)
        );
        assert_eq!(
            carrick_hal::ForeignMmSnapshot::binding(&snap),
            ForeignMmBinding::for_aarch64(asid, Gpa::new(0x1_0000_0000))
        );
        assert!(snap.matches(&snap));
    }

    #[test]
    fn retirement_proof_exposes_exact_root_slot_coordinates() {
        let proof = MmRootRetirementProof::<TestBrand>::mint(&TEST_SEAL, (0x8000_0000, 0x20_0000));
        assert_eq!(proof.root_slot_base(), 0x8000_0000);
        assert_eq!(proof.root_slot_size(), 0x20_0000);
        assert_eq!(proof.base(), 0x8000_0000);
        assert_eq!(proof.size(), 0x20_0000);
    }

    #[test]
    fn instruction_receipt_detects_tracked_code_content_write() {
        let tracker = crate::code_content::CodeContent::new(0x2000);
        let obs = tracker.observe(0x100, 4).expect("observe initial");

        let binding = CarrierForeignMmBinding::<TestBrand>::new(
            &TEST_SEAL,
            ForeignAsid::from_kernel_allocation(NonZeroU16::new(3).unwrap()),
            Gpa::new(0x2_0000_0000),
        );
        let snap = CarrierForeignMmSnapshot::from_parts(
            &TEST_SEAL,
            CarrierForeignMmSnapshotParts {
                mm: ForeignMmId::from_kernel_allocation(NonZeroU64::new(12).unwrap()),
                binding,
                backend_revision: ForeignBackendRevision::from_authority_raw(1),
                vma_revision: ForeignVmaRevision::from_authority_raw(1),
                frame_inventory_revision: ForeignFrameInventoryRevision::from_authority_raw(1),
                mapping_ids: Vec::new(),
                executable_ranges: Vec::new(),
                readable_ranges: Vec::new(),
            },
        );
        let base_receipt = CarrierForeignMmReceipt::new(&TEST_SEAL, snap.clone(), 4, Vec::new());
        let mut instr =
            InstructionReceipt::<TestBrand>::new(&TEST_SEAL, Box::new(base_receipt), vec![obs]);

        assert_eq!(instr.bytes_read(), 4);
        assert!(instr.authenticates(&snap));
        assert_eq!(
            instr.instruction_content_status(),
            ForeignInstructionContentStatus::UnchangedTrackedWrites
        );

        instr
            .begin_instruction_content()
            .expect("execution window begins cleanly");
        instr.finish_instruction_content();

        // A participating host write invalidates the observation.
        let _write = tracker.begin_write(0x100, 4).expect("tracked write");
        assert_eq!(
            instr.instruction_content_status(),
            ForeignInstructionContentStatus::Changed
        );
    }

    // ---- Cluster 3 tests ported from carrick-vmm-hvf (rule 16). Each one drives
    // moved logic with a portable owner and names the mutant it kills.

    fn ported_snapshot(
        mm: u64,
        asid: u16,
        root: u64,
        revisions: (u64, u64, u64),
        mapping: u64,
    ) -> CarrierForeignMmSnapshot<TestBrand> {
        CarrierForeignMmSnapshot::from_parts(
            &TEST_SEAL,
            CarrierForeignMmSnapshotParts {
                mm: ForeignMmId::from_kernel_allocation(NonZeroU64::new(mm).unwrap()),
                binding: CarrierForeignMmBinding::new(
                    &TEST_SEAL,
                    ForeignAsid::from_kernel_allocation(NonZeroU16::new(asid).unwrap()),
                    Gpa::new(root),
                ),
                backend_revision: ForeignBackendRevision::from_authority_raw(revisions.0),
                vma_revision: ForeignVmaRevision::from_authority_raw(revisions.1),
                frame_inventory_revision: ForeignFrameInventoryRevision::from_authority_raw(
                    revisions.2,
                ),
                mapping_ids: vec![MappingId::from_kernel_allocation(
                    NonZeroU64::new(mapping).unwrap(),
                )],
                executable_ranges: vec![
                    ForeignExecutableRange::from_kernel_projection(
                        GuestVa::new(0x0000_a000_4000_0000),
                        GuestVa::new(0x0000_a000_4000_4000),
                    )
                    .unwrap(),
                ],
                readable_ranges: vec![
                    ForeignReadableRange::from_kernel_projection(
                        GuestVa::new(0x0000_b000_5000_0000),
                        GuestVa::new(0x0000_b000_5000_2000),
                    )
                    .unwrap(),
                ],
            },
        )
    }

    /// Ported from HVF `structural_backing_owner_lifecycle_and_retained_backing`
    /// (its neutral half). Kills: `extent_for` testing `end < extent_end`
    /// (exact-fit refused), dropping the `checked_add` overflow refusal, and
    /// `read_bytes` ignoring `offset` in its owner-length bound.
    #[test]
    fn retained_backing_extent_for_and_read_bytes_bound_the_exact_extent() {
        let base = 0x0000_8800_1000_0000_u64;
        let mut owner = OwnedBufferOwner::new(0x4000, 0x8000_0000_0000_0005);
        let payload = *b"structural_extent_retention_payload!";
        owner.buf[..payload.len()].copy_from_slice(&payload);
        owner.buf[0x3ff8..].copy_from_slice(&0x8123_4567_89ab_cdef_u64.to_le_bytes());
        let backing = RetainedForeignMmBacking::<TestBrand, OwnedBufferOwner>::new(
            &TEST_SEAL,
            vec![RetainedForeignExtent::new(
                &TEST_SEAL,
                (base, 0x4000),
                owner,
            )],
        );

        // Exact fit and the last byte are inside; one past the end is not.
        assert_eq!(
            backing.extent_for(base, 0x4000).unwrap().key(),
            (base, 0x4000)
        );
        assert!(backing.extent_for(base + 0x3fff, 1).is_ok());
        assert_eq!(
            backing.extent_for(base + 0x3fff, 2).map(|e| e.key()),
            Err(ForeignMmTransportError::OwnerStale)
        );
        assert_eq!(
            backing.extent_for(base - 1, 1).map(|e| e.key()),
            Err(ForeignMmTransportError::OwnerStale)
        );
        assert_eq!(
            backing.extent_for(base + 0x1_0000, 0x4000).map(|e| e.key()),
            Err(ForeignMmTransportError::OwnerStale)
        );
        // An IPA+len that wraps u64 is refused, not wrapped into a match.
        let wrapping = RetainedForeignMmBacking::<TestBrand, OwnedBufferOwner>::new(
            &TEST_SEAL,
            vec![RetainedForeignExtent::new(
                &TEST_SEAL,
                (0, u64::MAX),
                OwnedBufferOwner::new(0x10, 9),
            )],
        );
        assert_eq!(
            wrapping.extent_for(u64::MAX - 0xf, 0x20).map(|e| e.key()),
            Err(ForeignMmTransportError::OwnerStale)
        );

        let mut buf = [0u8; 36];
        assert_eq!(backing.read_bytes(base, 0, &mut buf).unwrap(), 36);
        assert_eq!(buf, payload);
        let mut tail = [0u8; 8];
        assert_eq!(backing.read_bytes(base, 0x3ff8, &mut tail).unwrap(), 8);
        assert_eq!(u64::from_le_bytes(tail), 0x8123_4567_89ab_cdef);
        // The extent covers [base, base+8) but offset+len overruns the owner.
        assert!(backing.read_bytes(base, 0x3ff9, &mut tail).is_err());
        let mut oversized = vec![0u8; 0x4001];
        assert!(backing.read_bytes(base, 0, &mut oversized).is_err());

        // copy_from_pinned_owner keys the offset on the extent base and
        // returns the full 64-bit owner generation (high bit kept).
        let mut dst = [0u8; 8];
        let generation = copy_from_pinned_owner(&backing, base + 0x3ff8, &mut dst).unwrap();
        assert_eq!(u64::from_le_bytes(dst), 0x8123_4567_89ab_cdef);
        assert_eq!(generation.raw_for_probe(), 0x8000_0000_0000_0005);
    }

    /// Ported from HVF `foreign_mm_read_retries_each_stale_revision_domain`
    /// and `retained_foreign_lease_rejects_unrelated_or_tampered_successor_snapshot`.
    /// Kills dropping any single clause of `CarrierForeignMmSnapshot::matches`
    /// (and so of receipt authentication), and `with_updated_inventory`
    /// carrying the old inventory or dropping another domain.
    #[test]
    fn snapshot_matches_refuses_each_domain_and_inventory_update_moves_only_inventory() {
        let base = ported_snapshot(
            0x8000_0000_0000_0021,
            0x8a1,
            0x0000_9a01_3000_0000,
            (3, 4, 5),
            7,
        );
        assert!(base.matches(&base.clone()));
        let variants = [
            (
                "mm",
                ported_snapshot(
                    0x8000_0000_0000_0022,
                    0x8a1,
                    0x0000_9a01_3000_0000,
                    (3, 4, 5),
                    7,
                ),
            ),
            (
                "asid",
                ported_snapshot(
                    0x8000_0000_0000_0021,
                    0x8a2,
                    0x0000_9a01_3000_0000,
                    (3, 4, 5),
                    7,
                ),
            ),
            (
                "root",
                ported_snapshot(
                    0x8000_0000_0000_0021,
                    0x8a1,
                    0x0000_9a01_3200_0000,
                    (3, 4, 5),
                    7,
                ),
            ),
            (
                "backend",
                ported_snapshot(
                    0x8000_0000_0000_0021,
                    0x8a1,
                    0x0000_9a01_3000_0000,
                    (6, 4, 5),
                    7,
                ),
            ),
            (
                "vma",
                ported_snapshot(
                    0x8000_0000_0000_0021,
                    0x8a1,
                    0x0000_9a01_3000_0000,
                    (3, 6, 5),
                    7,
                ),
            ),
            (
                "inventory",
                ported_snapshot(
                    0x8000_0000_0000_0021,
                    0x8a1,
                    0x0000_9a01_3000_0000,
                    (3, 4, 6),
                    7,
                ),
            ),
            (
                "mapping",
                ported_snapshot(
                    0x8000_0000_0000_0021,
                    0x8a1,
                    0x0000_9a01_3000_0000,
                    (3, 4, 5),
                    8,
                ),
            ),
            ("exec", {
                let mut parts = ported_snapshot(
                    0x8000_0000_0000_0021,
                    0x8a1,
                    0x0000_9a01_3000_0000,
                    (3, 4, 5),
                    7,
                );
                parts.executable_ranges.clear();
                parts
            }),
            ("readable", {
                let mut parts = ported_snapshot(
                    0x8000_0000_0000_0021,
                    0x8a1,
                    0x0000_9a01_3000_0000,
                    (3, 4, 5),
                    7,
                );
                parts.readable_ranges.clear();
                parts
            }),
        ];
        for (domain, variant) in &variants {
            assert!(!base.matches(variant), "{domain} change must not match");
            let receipt = CarrierForeignMmReceipt::new(&TEST_SEAL, base.clone(), 4, Vec::new());
            assert!(
                !receipt.authenticates(variant),
                "{domain} change must not authenticate the receipt"
            );
        }

        let successor = base.with_updated_inventory(
            &TEST_SEAL,
            vec![MappingId::from_kernel_allocation(
                NonZeroU64::new(8).unwrap(),
            )],
            ForeignFrameInventoryRevision::from_authority_raw(6),
        );
        assert!(!base.matches(&successor));
        assert_eq!(successor.frame_inventory_revision().raw_for_probe(), 6);
        // Every non-inventory domain is the base's.
        let expected = ported_snapshot(
            0x8000_0000_0000_0021,
            0x8a1,
            0x0000_9a01_3000_0000,
            (3, 4, 6),
            8,
        );
        assert!(successor.matches(&expected));
    }

    struct ScriptedLiveAuthority {
        observed: CarrierForeignMmSnapshot<TestBrand>,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl carrick_hal::ForeignMmLiveAuthority for ScriptedLiveAuthority {
        fn snapshot(
            &self,
            _deadline: std::time::Instant,
        ) -> Result<Box<dyn carrick_hal::ForeignMmSnapshot>, ForeignMmTransportError> {
            self.calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(Box::new(self.observed.clone()))
        }
    }

    /// Ported from HVF `foreign_mm_read_deadline_bounds_mutation_coordinator_contention`
    /// (the neutral deadline arm). Kills: skipping the expired-deadline refusal,
    /// and returning `true` without comparing the observed snapshot.
    #[test]
    fn live_snapshot_matches_refuses_an_expired_deadline_and_compares_observed() {
        let expected = ported_snapshot(0x31, 0x8a1, 0x0000_9a01_3000_0000, (3, 4, 5), 7);
        let authority = ScriptedLiveAuthority {
            observed: expected.clone(),
            calls: std::sync::atomic::AtomicUsize::new(0),
        };
        let future = std::time::Instant::now() + std::time::Duration::from_secs(60);
        assert_eq!(
            live_snapshot_matches(&authority, &expected, future),
            Ok(true)
        );
        let stale = ported_snapshot(0x31, 0x8a1, 0x0000_9a01_3000_0000, (3, 9, 5), 7);
        assert_eq!(live_snapshot_matches(&authority, &stale, future), Ok(false));
        let calls = authority.calls.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(calls, 2);
        assert_eq!(
            live_snapshot_matches(&authority, &expected, std::time::Instant::now()),
            Err(ForeignMmTransportError::TimedOut)
        );
        // An expired deadline refuses before touching the live authority.
        assert_eq!(
            authority.calls.load(std::sync::atomic::Ordering::Relaxed),
            calls
        );
    }

    struct PortedEl1Target(crate::Stage1Authority);

    impl el1_publication::ForeignEl1Target for PortedEl1Target {
        fn page_tables_authority(&self) -> crate::Stage1Authority {
            self.0.clone()
        }
        fn descriptor_txn_slots(&self) -> Option<&'static carrick_el1_abi::DescriptorTxnSlots> {
            None
        }
    }

    /// Records the binding admission was asked for, then refuses it with a
    /// sentinel so reaching admission is observable.
    #[derive(Default)]
    struct AdmissionProbe {
        admitted: Vec<ForeignMmBinding>,
    }

    impl carrick_hal::ForeignMmInvalidator for AdmissionProbe {
        fn invalidate_exact_asid(
            &mut self,
            _binding: ForeignMmBinding,
            _deadline: std::time::Instant,
        ) -> Result<(), ForeignMmTransportError> {
            panic!("authentication must never invalidate");
        }
        fn admit_borrowed_ttbr0(
            &mut self,
            binding: ForeignMmBinding,
        ) -> Result<Box<dyn carrick_guest_mem::BorrowedTtbr0Admission>, ForeignMmTransportError>
        {
            self.admitted.push(binding);
            Err(ForeignMmTransportError::Retry)
        }
    }

    fn ported_el1_target(base: u64) -> PortedEl1Target {
        PortedEl1Target(crate::Stage1Authority::new_with_manager(Some(
            carrick_mmu_core::aarch64::PageTableManager::new(
                carrick_mem::memory::stage1_hvpatch_page_tables(),
                base,
                carrick_mem::memory::AARCH64_LINUX_PAGE_TABLE_LAYOUT,
            ),
        )))
    }

    /// Ported from HVF `foreign_el1_publisher_authenticates_the_exact_target_before_submission`
    /// (the authentication arms; the lent-vCPU submission stays in HVF).
    /// Kills: dropping the guest-owner check, dropping the live-root check, and
    /// admitting a binding other than the requested ASID and root.
    #[test]
    fn foreign_el1_publisher_authenticates_owner_and_exact_root_before_admission() {
        let target_root = carrick_mem::memory::LINUX_PAGE_TABLES_BASE;
        let target = ported_el1_target(target_root);
        let mm =
            ForeignMmId::from_kernel_allocation(NonZeroU64::new(0x8000_0000_0000_0720).unwrap());
        let asid = ForeignAsid::from_kernel_allocation(NonZeroU16::new(0x8a1).unwrap());
        let binding =
            CarrierForeignMmBinding::<TestBrand>::new(&TEST_SEAL, asid, Gpa::new(target_root));
        let mut probe = AdmissionProbe::default();

        // Host-owned target: never reaches EL1 admission.
        assert!(matches!(
            el1_publication::ForeignEl1Publisher::authenticate(
                &TEST_SEAL, &mut probe, &target, mm, binding
            ),
            Err(ForeignMmTransportError::AuthorityUnavailable)
        ));
        assert!(probe.admitted.is_empty());

        target
            .0
            .select_live_descriptor_owner(carrick_mmu_core::aarch64::LiveDescriptorOwner::Guest);
        // Another MM's root under the target's identity is not the target.
        let wrong_root = CarrierForeignMmBinding::<TestBrand>::new(
            &TEST_SEAL,
            asid,
            Gpa::new(target_root + 0x20_0000),
        );
        assert!(matches!(
            el1_publication::ForeignEl1Publisher::authenticate(
                &TEST_SEAL, &mut probe, &target, mm, wrong_root
            ),
            Err(ForeignMmTransportError::MissingBinding)
        ));
        assert!(probe.admitted.is_empty());

        // The exact target reaches admission with exactly its own binding.
        assert!(matches!(
            el1_publication::ForeignEl1Publisher::authenticate(
                &TEST_SEAL, &mut probe, &target, mm, binding
            ),
            Err(ForeignMmTransportError::Retry)
        ));
        assert_eq!(
            probe.admitted,
            vec![ForeignMmBinding::for_aarch64(asid, Gpa::new(target_root))]
        );
    }
}
