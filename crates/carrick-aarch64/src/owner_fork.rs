//! Carrier-neutral owner-selected fork physical custody, table-arena resolver,
//! shared-file futex inheritance math, and request/completion identity checks.
//!
//! Carrier-specific custody (`CarrierVmCustody`, `HvpatchFrameInventory`,
//! `MmAccessState`, `ProcessSpec`, and `applevisor::vm::VirtualMachineInstance`)
//! stays in the carrier crate behind [`OwnerForkPhysicalBackend`] and
//! [`StructuralArenaOwner`].

use core::marker::PhantomData;
use core::num::NonZeroU64;
use std::sync::Arc;

use carrick_el1_abi::{
    PortalForkCompletion, PortalForkCustody, PortalForkRequest, PortalForkTableArena,
};
use carrick_hal::TrapError;

use crate::alias_registry::InventoryBackingIdentity;
use crate::fork::ForkCustody;

/// Callback retaining a host-owned backing allocation by `(handle, generation)`.
pub type RetainHostBacking = Arc<
    dyn Fn(NonZeroU64, NonZeroU64) -> Option<Arc<dyn carrick_hal::fork_stock::HostBackingRetention>>
        + Send
        + Sync,
>;

/// Carrier-private brand authenticating owner-fork custody objects
/// ([`ForkPhysicalCustody`], [`ForkPhysicalRetention`], and
/// [`ForkTableResolver`]).
///
/// # Safety
///
/// [`Self::Seal`] must be a crate-private, non-`Default` token minted only by
/// the owning carrier.
///
/// Safe external crates cannot mint their own brand:
///
/// ```compile_fail,E0200
/// use carrick_aarch64::owner_fork::OwnerForkBrand;
///
/// enum ForeignBrand {}
/// struct ForeignSeal;
/// impl OwnerForkBrand for ForeignBrand {
///     type Seal = ForeignSeal;
/// }
/// ```
pub unsafe trait OwnerForkBrand {
    /// Crate-private, non-`Default` seal minted only by the owning carrier.
    type Seal;
}

/// Read-only view of a retained structural page-table arena owner.
///
/// # Safety
///
/// The pointer returned by [`Self::ptr`] must remain valid for reads and writes
/// over `[0, self.physical_size())` for at least as long as `self` is retained.
pub unsafe trait StructuralArenaOwner: Send + Sync {
    /// Guest-physical base IPA of the structural arena.
    fn physical_ipa(&self) -> u64;
    /// Byte length of the structural arena.
    fn physical_size(&self) -> usize;
    /// Host base pointer backing `[physical_ipa, physical_ipa + physical_size)`.
    fn ptr(&self) -> *mut u8;
}

/// Read-only view of one retained physical mapping backing an owner-fork
/// extent.
///
/// # Safety
///
/// [`Self::host_base`] must point to a live host allocation covering at least
/// the `len` reported in the paired [`OwnerForkRecordSnapshot`] for as long as
/// `self` and its paired stage-2 pin remain alive.
pub unsafe trait OwnerForkMappingView {
    /// Base host pointer of the retained mapping.
    fn host_base(&self) -> *mut u8;
    /// Mark `[offset, offset + len)` dirty for instruction-cache maintenance.
    fn mark_icache_dirty(&self, offset: usize, len: usize);
}

// SAFETY: delegating through `Arc<M>` preserves the lifetime and validity
// invariants of `M: OwnerForkMappingView`.
unsafe impl<M: OwnerForkMappingView> OwnerForkMappingView for Arc<M> {
    fn host_base(&self) -> *mut u8 {
        M::host_base(self)
    }
    fn mark_icache_dirty(&self, offset: usize, len: usize) {
        M::mark_icache_dirty(self, offset, len);
    }
}

/// Exact snapshot of a pinned stage-2 physical record returned by
/// [`OwnerForkPhysicalBackend::retain_extent`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OwnerForkRecordSnapshot {
    pub record_id: carrick_core_abi::mm::custody::CarrierStage2RecordId,
    pub ipa: u64,
    pub len: usize,
    pub host_addr: usize,
    pub perms: u64,
    pub logical_owner_generation: Option<u64>,
}

/// Pinned physical extent returned by [`OwnerForkPhysicalBackend::retain_extent`].
pub struct RetainedOwnerForkExtent<P, M> {
    pub pin: P,
    pub mapping: M,
    pub record: OwnerForkRecordSnapshot,
}

/// The carrier half of ending one owner-fork pin (#4102 L6a-2 part 2b).
///
/// A pin is a lease on one carrier extent, minted by
/// [`OwnerForkPhysicalBackend::retain_extent`]. The neutral custody that
/// holds it decides when it ends: [`ForkPhysicalRetention::release`] and
/// [`NativeChildPhysical::release`] take the owning carrier's seal and hand
/// each pin to the venue their caller already holds, so the release runs
/// under the borrow the retiring crossing holds rather than wherever the
/// custody happens to drop. The carrier only applies the verdict: return
/// the pin to its memory owner and finish any unmap the pin deferred.
pub trait OwnerForkPinRelease<P> {
    /// Return `pin` to the carrier's memory owner.
    fn release_pin(&mut self, pin: P);
}

/// The pins one retention has taken so far, each beside its mapping (#4120
/// review P0). A retention pushes every pin here the moment
/// [`OwnerForkPhysicalBackend::retain_extent`] mints it, before it checks
/// anything about it. Only [`PinFunnel::keep`], on the path that returns a
/// [`ForkPhysicalRetention`], takes them out; every other exit (an
/// `Ok(None)` refusal, an `Err`, a `?`) drops the funnel, and the drop hands
/// each pin back to the backend through
/// [`OwnerForkPhysicalBackend::release_pin`]. So no early return can lose a
/// pin, including one added later.
struct PinFunnel<'c, C: OwnerForkPhysicalBackend> {
    backend: &'c C,
    frames: Vec<(C::Pin, C::Mapping)>,
}

impl<'c, C: OwnerForkPhysicalBackend> PinFunnel<'c, C> {
    fn new(backend: &'c C) -> Self {
        Self {
            backend,
            frames: Vec::new(),
        }
    }

    /// Hold one freshly minted pin until the retention keeps or refuses it.
    fn hold(&mut self, pin: C::Pin, mapping: C::Mapping) -> &(C::Pin, C::Mapping) {
        self.frames.push((pin, mapping));
        let last = self.frames.len() - 1;
        &self.frames[last]
    }

    /// The pins the returned retention keeps, in the order they were taken.
    fn keep(mut self) -> Vec<(C::Pin, C::Mapping)> {
        core::mem::take(&mut self.frames)
    }
}

impl<C: OwnerForkPhysicalBackend> Drop for PinFunnel<'_, C> {
    fn drop(&mut self) {
        // As `ForkPhysicalRetention::release`: the view goes before its pin.
        for (pin, mapping) in self.frames.drain(..) {
            drop(mapping);
            self.backend.release_pin(pin);
        }
    }
}

/// Retention receipt type produced by a [`ForkPhysicalCustody`] for backend `C`.
pub type BackendForkPhysicalRetention<B, C> = ForkPhysicalRetention<
    B,
    <C as OwnerForkPhysicalBackend>::Pin,
    <C as OwnerForkPhysicalBackend>::Mapping,
    <C as OwnerForkPhysicalBackend>::NativeOwner,
>;

/// Carrier-specific physical backing operations needed by
/// [`ForkPhysicalCustody`].
///
/// # Safety
///
/// Implementors must guarantee that whenever [`Self::retain_extent`] returns
/// `Ok(Some(RetainedOwnerForkExtent { pin, mapping, record }))`:
/// 1. `mapping.host_base()` points to a live host allocation covering at least
///    `record.len` readable and writable bytes for as long as `(pin, mapping)`
///    remain alive.
/// 2. `record.host_addr == mapping.host_base() as usize`.
/// 3. Distinct `record.record_id` values correspond to non-overlapping host
///    allocations so two retained extents with distinct `record_id`s never
///    alias in host memory.
///
/// [`Self::retain_shared_frame`] carries the same allocation, identity and
/// pin lifetime requirements, but grants no access to the bytes. Its mapping
/// can be used for address comparison only.
///
/// Safe external crates cannot implement a backend:
///
/// ```compile_fail,E0200
/// use carrick_aarch64::owner_fork::{
///     OwnerForkMappingView, OwnerForkPhysicalBackend, RetainedOwnerForkExtent,
/// };
///
/// struct DummyMap;
/// unsafe impl OwnerForkMappingView for DummyMap {
///     fn host_base(&self) -> *mut u8 { core::ptr::null_mut() }
///     fn mark_icache_dirty(&self, _: usize, _: usize) {}
/// }
/// struct SafeBackend;
/// impl OwnerForkPhysicalBackend for SafeBackend {
///     type Pin = ();
///     type Mapping = DummyMap;
///     type NativeOwner = ();
///     fn transfer_carrier(&self) -> core::num::NonZeroU64 {
///         core::num::NonZeroU64::new(1).unwrap()
///     }
///     fn retain_extent(
///         &self,
///         _: u64,
///         _: u64,
///     ) -> Result<Option<RetainedOwnerForkExtent<(), DummyMap>>, carrick_hal::TrapError> {
///         Ok(None)
///     }
///     fn upgrade_native_owner(&self, _: u64, _: u64) -> Option<()> { None }
///     fn release_pin(&self, _: ()) {}
///     fn publish_user_executable(
///         &self,
///         _: u64,
///         _: u64,
///     ) -> Result<(), carrick_mmu_core::aarch64::PageTableError> {
///         Ok(())
///     }
/// }
/// ```
pub unsafe trait OwnerForkPhysicalBackend {
    /// Stage-2 pin type keeping the physical record live.
    type Pin;
    /// Retained host-mapping allocation type.
    type Mapping: OwnerForkMappingView;
    /// Retained native-frame owner type.
    type NativeOwner;

    /// Transfer-carrier identity that incoming `PortalForkRequest`s must match.
    fn transfer_carrier(&self) -> NonZeroU64;

    /// Pin the exact physical extent covering `[ipa, ipa + len)`.
    #[allow(clippy::type_complexity)]
    fn retain_extent(
        &self,
        ipa: u64,
        len: u64,
    ) -> Result<Option<RetainedOwnerForkExtent<Self::Pin, Self::Mapping>>, TrapError>;

    /// Hold the shared frame containing `ipa` for inheritance. The child
    /// keeps the original mapping and permissions. No host copy is needed.
    #[allow(clippy::type_complexity)]
    fn retain_shared_frame(
        &self,
        ipa: u64,
    ) -> Result<Option<RetainedOwnerForkExtent<Self::Pin, Self::Mapping>>, TrapError> {
        self.retain_extent(ipa, 1)
    }

    /// Upgrade any live native-frame backing owner for `(ipa, generation)`.
    fn upgrade_native_owner(&self, ipa: u64, generation: u64) -> Option<Self::NativeOwner>;

    /// Take back a pin [`Self::retain_extent`] minted that no retention
    /// keeps: the retention that took it was refused or failed before it
    /// could return it (#4120 review P0). Every such pin comes back here,
    /// through [`ForkPhysicalCustody`]'s pin funnel, on every exit path. A
    /// backend whose pin releases itself on drop drops it; one whose pin is
    /// a linear lease with no `Drop` release (soft A64) ends it under the
    /// carrier borrow the backend holds.
    fn release_pin(&self, pin: Self::Pin);

    /// Publish `[ipa, ipa + len)` for user instruction execution after a
    /// structural control copy.
    fn publish_user_executable(
        &self,
        ipa: u64,
        len: u64,
    ) -> Result<(), carrick_mmu_core::aarch64::PageTableError>;
}

/// A pin owns the exact physical record and allocation selected by the owner.
/// No host pointer can outlive its source allocation through this receipt.
///
/// Fields are private and no external constructor exists; instances are minted
/// exclusively by [`ForkPhysicalCustody`]:
///
/// ```compile_fail,E0451
/// use carrick_aarch64::owner_fork::{ForkPhysicalRetention, OwnerForkBrand};
/// use carrick_el1_abi::PortalForkCustody;
///
/// enum ForeignBrand {}
/// struct ForeignSeal;
/// unsafe impl OwnerForkBrand for ForeignBrand {
///     type Seal = ForeignSeal;
/// }
///
/// let _ = ForkPhysicalRetention::<ForeignBrand, (), (), ()> {
///     selected: PortalForkCustody::Frame {
///         va: 0x4000,
///         ipa: 0x8000,
///         len: 4096,
///         shared: false,
///     },
///     _frames: Vec::new(),
///     _native_owners: Vec::new(),
///     source: None,
///     _brand: core::marker::PhantomData,
/// };
/// ```
#[must_use = "a fork retention ends only through its sealed release"]
pub struct ForkPhysicalRetention<B: OwnerForkBrand, P, M, N> {
    selected: PortalForkCustody,
    _frames: Vec<(P, M)>,
    _native_owners: Vec<N>,
    source: Option<Arc<dyn carrick_hal::fork_stock::HostBackingRetention>>,
    _brand: PhantomData<fn() -> B>,
}

impl<B: OwnerForkBrand, P, M, N> core::fmt::Debug for ForkPhysicalRetention<B, P, M, N> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("ForkPhysicalRetention")
            .field("selected", &self.selected)
            .finish_non_exhaustive()
    }
}

impl<B: OwnerForkBrand, P, M, N> ForkPhysicalRetention<B, P, M, N> {
    /// Retained host-backing token when `selected` was
    /// [`PortalForkCustody::HostBacking`].
    pub fn retained_host_backing(
        &self,
    ) -> Option<Arc<dyn carrick_hal::fork_stock::HostBackingRetention>> {
        self.source.clone()
    }

    /// Exact owner-selected custody descriptor retained by this receipt.
    pub fn selected(&self) -> PortalForkCustody {
        self.selected
    }

    /// End this receipt: drop each retained mapping view, then hand its pin
    /// to `venue`, under the owning carrier's seal. The receipt's native
    /// owners and host backing drop with it.
    ///
    /// Another carrier's seal does not release it:
    ///
    /// ```compile_fail,E0308
    /// use carrick_aarch64::owner_fork::{
    ///     ForkPhysicalRetention, OwnerForkBrand, OwnerForkPinRelease,
    /// };
    /// enum Carrier {}
    /// pub struct CarrierSeal(());
    /// unsafe impl OwnerForkBrand for Carrier {
    ///     type Seal = CarrierSeal;
    /// }
    /// pub struct ForeignSeal(());
    /// struct Venue;
    /// impl OwnerForkPinRelease<()> for Venue {
    ///     fn release_pin(&mut self, _: ()) {}
    /// }
    /// fn forge(row: ForkPhysicalRetention<Carrier, (), (), ()>, seal: &ForeignSeal) {
    ///     row.release(seal, &mut Venue);
    /// }
    /// ```
    pub fn release(self, _seal: &B::Seal, venue: &mut impl OwnerForkPinRelease<P>) {
        let Self {
            _frames: frames,
            _native_owners: native_owners,
            source,
            ..
        } = self;
        for (pin, mapping) in frames {
            drop(mapping);
            venue.release_pin(pin);
        }
        drop(native_owners);
        drop(source);
    }

    /// Test-only inspection of the retained `(pin, mapping)` slices under the
    /// owning carrier's seal.
    #[cfg(any(test, feature = "test-support"))]
    pub fn retained_frames(&self, _seal: &B::Seal) -> &[(P, M)] {
        &self._frames
    }
}

/// One native child MM's physical custody in an AArch64 carrier's fork
/// stock (#4102 L6a-1, moved from `carrick-vmm-hvf`'s `fork_stock.rs`): the
/// [`ForkPhysicalRetention`]s its fork inherited, ordered by VA, every byte
/// source its custody holds, and the frames supplied to it since birth with
/// their rollback.
///
/// Building one takes the owning carrier's `&B::Seal`, so no other crate
/// can mint custody under a carrier's brand:
///
/// ```compile_fail,E0451
/// use carrick_aarch64::owner_fork::{NativeChildPhysical, OwnerForkBrand};
/// enum ForeignBrand {}
/// pub struct ForeignSeal(());
/// unsafe impl OwnerForkBrand for ForeignBrand {
///     type Seal = ForeignSeal;
/// }
/// let _ = NativeChildPhysical::<ForeignBrand, (), (), ()> {
///     inherited: Vec::new(),
///     sources: Default::default(),
///     supplied: None,
///     rollback: Default::default(),
/// };
/// ```
///
/// Nor through a constructor with another brand's seal:
///
/// ```compile_fail,E0308
/// use carrick_aarch64::owner_fork::{NativeChildPhysical, OwnerForkBrand};
/// enum Carrier {}
/// pub struct CarrierSeal(());
/// unsafe impl OwnerForkBrand for Carrier {
///     type Seal = CarrierSeal;
/// }
/// enum Foreign {}
/// pub struct ForeignSeal(());
/// unsafe impl OwnerForkBrand for Foreign {
///     type Seal = ForeignSeal;
/// }
/// fn forge(seal: &ForeignSeal) -> NativeChildPhysical<Carrier, (), (), ()> {
///     NativeChildPhysical::empty(seal)
/// }
/// ```
///
/// It is `#[must_use]` (#4120 review P1): a custody dropped without its
/// sealed release leaks every linear pin it holds on a backend whose pins
/// have no `Drop` release, so discarding one is refused where lints deny:
///
/// ```compile_fail
/// #![deny(unused_must_use)]
/// use carrick_aarch64::owner_fork::{NativeChildPhysical, OwnerForkBrand};
/// enum Carrier {}
/// struct Seal;
/// unsafe impl OwnerForkBrand for Carrier {
///     type Seal = Seal;
/// }
/// fn discard() {
///     NativeChildPhysical::<Carrier, (), (), ()>::empty(&Seal);
/// }
/// ```
#[must_use = "a child custody ends only through its sealed release"]
pub struct NativeChildPhysical<B: OwnerForkBrand, P, M, N> {
    inherited: Vec<ForkPhysicalRetention<B, P, M, N>>,
    /// Backing windows owned directly by this MM from birth (for example a
    /// prepared native exec successor's root table slot and opaque stack/vDSO
    /// regions), linearly released through [`Self::release_with_backings`].
    owned_backings: Vec<N>,
    sources: carrick_hal::fork_stock::ForkHostBackingCustody,
    supplied: Option<carrick_hal::physical_grants::NativePhysicalGrants<N>>,
    rollback: Arc<carrick_hal::physical_grants::PhysicalGrantRollback>,
}

/// A child's custody releases on drop exactly when its carrier's brand says
/// its pins do: HVF's record pins release through their ledger's own mutex.
/// Soft A64's brand does not: its linear pins need the sealed release, so
/// its stock takes its own sink, never `DropReleases`.
impl<B: OwnerForkBrand + carrick_hal::fork_stock::ReleasesOnDrop, P, M, N>
    carrick_hal::fork_stock::ReleasesOnDrop for NativeChildPhysical<B, P, M, N>
{
}

impl<B: OwnerForkBrand, P, M, N> NativeChildPhysical<B, P, M, N> {
    /// A child's custody over the rows its fork retained.
    ///
    /// The retentions themselves are kept ordered, rather than a second
    /// VA-to-output authority: first touch finds one covering frame in
    /// logarithmic work even after a large fork. Every inherited host
    /// backing seeds [`Self::fork_sources`].
    pub fn new(_seal: &B::Seal, mut inherited: Vec<ForkPhysicalRetention<B, P, M, N>>) -> Self {
        inherited.sort_by_key(|row| match row.selected() {
            PortalForkCustody::Frame { va, .. } => va,
            _ => u64::MAX,
        });
        let mut sources = carrick_hal::fork_stock::ForkHostBackingCustody::default();
        for row in &inherited {
            if let Some(source) = row.retained_host_backing() {
                sources.inherit(source);
            }
        }
        Self {
            inherited,
            owned_backings: Vec::new(),
            sources,
            supplied: None,
            rollback: Arc::default(),
        }
    }

    /// Custody for a prepared native exec successor whose stage-2 windows
    /// (`owned_backings`) are linearly released on retirement/cancellation.
    ///
    /// Requires the owning carrier's exact seal:
    /// ```compile_fail,E0308
    /// use carrick_aarch64::owner_fork::{NativeChildPhysical, OwnerForkBrand};
    /// enum Carrier {}
    /// pub struct CarrierSeal(());
    /// struct ForeignSeal;
    /// unsafe impl OwnerForkBrand for Carrier {
    ///     type Seal = CarrierSeal;
    /// }
    /// fn forge(seal: &ForeignSeal) -> NativeChildPhysical<Carrier, (), (), ()> {
    ///     NativeChildPhysical::with_owned_backings(seal, Vec::new())
    /// }
    /// ```
    pub fn with_owned_backings(_seal: &B::Seal, owned_backings: Vec<N>) -> Self {
        Self {
            inherited: Vec::new(),
            owned_backings,
            sources: carrick_hal::fork_stock::ForkHostBackingCustody::default(),
            supplied: None,
            rollback: Arc::default(),
        }
    }

    /// Custody with no inherited rows: an exec successor's, or a child
    /// whose fork selected none.
    pub fn empty(seal: &B::Seal) -> Self {
        Self::new(seal, Vec::new())
    }

    /// End this MM's custody under the owning carrier's seal: every pin
    /// its inherited rows hold goes to `venue` ([`ForkPhysicalRetention::release`]),
    /// in VA order; its sources and supplied frames drop with it. The
    /// neutral owner that retires the fork crossing calls this, under the
    /// carrier borrow it already holds.
    ///
    /// Another carrier's seal does not release it:
    ///
    /// ```compile_fail,E0308
    /// use carrick_aarch64::owner_fork::{
    ///     NativeChildPhysical, OwnerForkBrand, OwnerForkPinRelease,
    /// };
    /// enum Carrier {}
    /// pub struct CarrierSeal(());
    /// unsafe impl OwnerForkBrand for Carrier {
    ///     type Seal = CarrierSeal;
    /// }
    /// pub struct ForeignSeal(());
    /// struct Venue;
    /// impl OwnerForkPinRelease<()> for Venue {
    ///     fn release_pin(&mut self, _: ()) {}
    /// }
    /// fn forge(custody: NativeChildPhysical<Carrier, (), (), ()>, seal: &ForeignSeal) {
    ///     custody.release(seal, &mut Venue);
    /// }
    /// ```
    ///
    /// It is released once: the release consumes the custody, so no pin it
    /// held can go back to the carrier twice (the binding is `mut`, so only
    /// the move refuses the second call):
    ///
    /// ```compile_fail,E0382
    /// use carrick_aarch64::owner_fork::{
    ///     NativeChildPhysical, OwnerForkBrand, OwnerForkPinRelease,
    /// };
    /// enum Carrier {}
    /// pub struct CarrierSeal(());
    /// unsafe impl OwnerForkBrand for Carrier {
    ///     type Seal = CarrierSeal;
    /// }
    /// struct Venue;
    /// impl OwnerForkPinRelease<()> for Venue {
    ///     fn release_pin(&mut self, _: ()) {}
    /// }
    /// fn twice(mut custody: NativeChildPhysical<Carrier, (), (), ()>, seal: &CarrierSeal) {
    ///     custody.release(seal, &mut Venue);
    ///     custody.release(seal, &mut Venue);
    /// }
    /// ```
    pub fn release(self, seal: &B::Seal, venue: &mut impl OwnerForkPinRelease<P>) {
        for row in self.inherited {
            row.release(seal, venue);
        }
    }

    /// End this MM's custody under the owning carrier's seal, releasing every
    /// inherited pin to `venue` and then every supplied backing owner `N` to
    /// `release_backing` (for carriers whose supplied backing owners retire
    /// under a stage-2 borrow rather than a `Drop` impl).
    ///
    /// Consumes `self` linearly under `&B::Seal`; a foreign seal (`E0308`) or
    /// second release (`E0382`) is refused at compile time:
    /// ```compile_fail,E0308
    /// use carrick_aarch64::owner_fork::{
    ///     NativeChildPhysical, OwnerForkBrand, OwnerForkPinRelease,
    /// };
    /// enum Carrier {}
    /// pub struct CarrierSeal(());
    /// struct ForeignSeal;
    /// unsafe impl OwnerForkBrand for Carrier {
    ///     type Seal = CarrierSeal;
    /// }
    /// struct Venue;
    /// impl OwnerForkPinRelease<()> for Venue {
    ///     fn release_pin(&mut self, _: ()) {}
    /// }
    /// fn wrong_seal(
    ///     custody: NativeChildPhysical<Carrier, (), (), ()>,
    ///     seal: &ForeignSeal,
    ///     venue: &mut Venue,
    /// ) {
    ///     custody.release_with_backings(seal, venue, |_, _| {});
    /// }
    /// ```
    /// ```compile_fail,E0382
    /// use carrick_aarch64::owner_fork::{
    ///     NativeChildPhysical, OwnerForkBrand, OwnerForkPinRelease,
    /// };
    /// enum Carrier {}
    /// struct Seal;
    /// unsafe impl OwnerForkBrand for Carrier {
    ///     type Seal = Seal;
    /// }
    /// struct Venue;
    /// impl OwnerForkPinRelease<()> for Venue {
    ///     fn release_pin(&mut self, _: ()) {}
    /// }
    /// fn double_release(
    ///     custody: NativeChildPhysical<Carrier, (), (), ()>,
    ///     venue: &mut Venue,
    /// ) {
    ///     custody.release_with_backings(&Seal, venue, |_, _| {});
    ///     custody.release_with_backings(&Seal, venue, |_, _| {});
    /// }
    /// ```
    pub fn release_with_backings<V: OwnerForkPinRelease<P>>(
        self,
        seal: &B::Seal,
        venue: &mut V,
        mut release_backing: impl FnMut(&mut V, N),
    ) where
        N: Send + 'static,
    {
        for row in self.inherited {
            row.release(seal, venue);
        }
        if let Some(supplied) = self.supplied {
            supplied.release_backings(|backing| release_backing(venue, backing));
        }
        for backing in self.owned_backings {
            release_backing(venue, backing);
        }
    }

    /// Every byte source this MM's custody holds, as a fork from this MM
    /// must retain them. `sources` is that one set: [`Self::new`] seeds it
    /// from the rows inherited at birth, and an exec image or a native
    /// private file mapping adds its source there after birth (and the
    /// ring's release list removes it). Reading only the inherited rows
    /// refused every fork whose parent maps a source it acquired after
    /// birth (an exec successor's own image) as `Inventory`, which the guest
    /// saw as EAGAIN.
    pub fn fork_sources(&self) -> carrick_hal::fork_stock::ForkHostBackingCustody {
        self.sources.clone()
    }

    /// The byte sources this MM's custody holds.
    pub fn sources(&self) -> &carrick_hal::fork_stock::ForkHostBackingCustody {
        &self.sources
    }

    /// Add or release a byte source acquired after birth.
    pub fn sources_mut(&mut self) -> &mut carrick_hal::fork_stock::ForkHostBackingCustody {
        &mut self.sources
    }

    /// The frames supplied to this MM since birth, if any.
    pub fn supplied_grants(
        &self,
    ) -> Option<&carrick_hal::physical_grants::NativePhysicalGrants<N>> {
        self.supplied.as_ref()
    }

    /// The rollback every supplied frame's transaction shares.
    pub fn rollback(&self) -> &Arc<carrick_hal::physical_grants::PhysicalGrantRollback> {
        &self.rollback
    }

    /// The private inherited frame row covering the page at `address`, if
    /// one does: a shared row, a host backing or a structural copy never
    /// does, nor a row that ends inside the page.
    pub fn inherited_frame(
        &self,
        address: carrick_guest_arch::UserVa,
    ) -> Option<PortalForkCustody> {
        let index = self
            .inherited
            .partition_point(|row| match row.selected() {
                PortalForkCustody::Frame { va, .. } => va <= address.raw(),
                _ => false,
            })
            .checked_sub(1)?;
        let selected = self.inherited[index].selected();
        let PortalForkCustody::Frame {
            va,
            len,
            shared: false,
            ..
        } = selected
        else {
            return None;
        };
        address
            .raw()
            .checked_sub(va)?
            .checked_add(4096)
            .filter(|end| *end <= len)
            .map(|_| selected)
    }
}

impl<B: OwnerForkBrand, P, M, N: Send + 'static> carrick_hal::physical_grants::NativeSupplyCustody
    for NativeChildPhysical<B, P, M, N>
{
    type Backing = N;
    fn supplied(
        &mut self,
    ) -> Option<&mut carrick_hal::physical_grants::NativePhysicalGrants<Self::Backing>> {
        self.supplied.as_mut()
    }
}

impl<B: OwnerForkBrand, P, M, N: Send + 'static>
    carrick_hal::physical_grants::NativePreparedSupplyCustody for NativeChildPhysical<B, P, M, N>
{
    fn retained_prepared_frame(
        &self,
        address: carrick_guest_arch::UserVa,
    ) -> Option<PortalForkCustody> {
        self.inherited_frame(address)
    }
    fn prepared_supply(
        &mut self,
        owner: carrick_hal::GuestFrameOwner,
    ) -> (
        &mut carrick_hal::physical_grants::NativePhysicalGrants<Self::Backing>,
        Arc<carrick_hal::physical_grants::PhysicalGrantRollback>,
    ) {
        let rollback = Arc::clone(&self.rollback);
        let grants = self
            .supplied
            .get_or_insert_with(|| carrick_hal::physical_grants::NativePhysicalGrants::new(owner));
        (grants, rollback)
    }
    fn host_backing_sources(
        &mut self,
    ) -> Option<&mut carrick_hal::fork_stock::ForkHostBackingCustody> {
        Some(&mut self.sources)
    }
}

impl<B: OwnerForkBrand, P, M, N> core::fmt::Debug for NativeChildPhysical<B, P, M, N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NativeChildPhysical")
            .field("inherited", &self.inherited)
            .field("supplied", &self.supplied)
            .finish_non_exhaustive()
    }
}

/// Carrier-neutral owner-fork physical custody driver, generic over
/// [`OwnerForkPhysicalBackend`].
///
/// Construction and published-exec retention require the owning carrier's
/// `&B::Seal`:
///
/// ```compile_fail,E0451
/// use carrick_aarch64::owner_fork::{
///     ForkPhysicalCustody, OwnerForkBrand, OwnerForkMappingView, OwnerForkPhysicalBackend,
///     RetainedOwnerForkExtent,
/// };
///
/// enum ForeignBrand {}
/// struct ForeignSeal;
/// unsafe impl OwnerForkBrand for ForeignBrand {
///     type Seal = ForeignSeal;
/// }
///
/// struct DummyMap;
/// unsafe impl OwnerForkMappingView for DummyMap {
///     fn host_base(&self) -> *mut u8 { core::ptr::null_mut() }
///     fn mark_icache_dirty(&self, _: usize, _: usize) {}
/// }
/// struct DummyBackend;
/// unsafe impl OwnerForkPhysicalBackend for DummyBackend {
///     type Pin = ();
///     type Mapping = DummyMap;
///     type NativeOwner = ();
///     fn transfer_carrier(&self) -> core::num::NonZeroU64 {
///         core::num::NonZeroU64::new(1).unwrap()
///     }
///     fn retain_extent(
///         &self,
///         _: u64,
///         _: u64,
///     ) -> Result<Option<RetainedOwnerForkExtent<(), DummyMap>>, carrick_hal::TrapError> {
///         Ok(None)
///     }
///     fn upgrade_native_owner(&self, _: u64, _: u64) -> Option<()> { None }
///     fn release_pin(&self, _: ()) {}
///     fn publish_user_executable(
///         &self,
///         _: u64,
///         _: u64,
///     ) -> Result<(), carrick_mmu_core::aarch64::PageTableError> {
///         Ok(())
///     }
/// }
///
/// let _ = ForkPhysicalCustody::<ForeignBrand, DummyBackend> {
///     backend: DummyBackend,
///     source: std::sync::Arc::new(|_, _| None),
///     _brand: core::marker::PhantomData,
/// };
/// ```
///
/// ```compile_fail,E0308
/// use carrick_aarch64::owner_fork::{
///     ForkPhysicalCustody, OwnerForkBrand, OwnerForkMappingView, OwnerForkPhysicalBackend,
///     RetainedOwnerForkExtent,
/// };
///
/// enum CarrierBrand {}
/// struct CarrierSeal;
/// unsafe impl OwnerForkBrand for CarrierBrand {
///     type Seal = CarrierSeal;
/// }
/// struct WrongSeal;
///
/// struct DummyMap;
/// unsafe impl OwnerForkMappingView for DummyMap {
///     fn host_base(&self) -> *mut u8 { core::ptr::null_mut() }
///     fn mark_icache_dirty(&self, _: usize, _: usize) {}
/// }
/// struct DummyBackend;
/// unsafe impl OwnerForkPhysicalBackend for DummyBackend {
///     type Pin = ();
///     type Mapping = DummyMap;
///     type NativeOwner = ();
///     fn transfer_carrier(&self) -> core::num::NonZeroU64 {
///         core::num::NonZeroU64::new(1).unwrap()
///     }
///     fn retain_extent(
///         &self,
///         _: u64,
///         _: u64,
///     ) -> Result<Option<RetainedOwnerForkExtent<(), DummyMap>>, carrick_hal::TrapError> {
///         Ok(None)
///     }
///     fn upgrade_native_owner(&self, _: u64, _: u64) -> Option<()> { None }
///     fn release_pin(&self, _: ()) {}
///     fn publish_user_executable(
///         &self,
///         _: u64,
///         _: u64,
///     ) -> Result<(), carrick_mmu_core::aarch64::PageTableError> {
///         Ok(())
///     }
/// }
///
/// let _ = ForkPhysicalCustody::<CarrierBrand, DummyBackend>::new(
///     &WrongSeal,
///     DummyBackend,
///     std::sync::Arc::new(|_, _| None),
/// );
/// ```
///
/// ```compile_fail,E0308
/// use carrick_aarch64::owner_fork::{
///     ForkPhysicalCustody, OwnerForkBrand, OwnerForkMappingView, OwnerForkPhysicalBackend,
///     RetainedOwnerForkExtent,
/// };
///
/// enum CarrierBrand {}
/// struct CarrierSeal;
/// unsafe impl OwnerForkBrand for CarrierBrand {
///     type Seal = CarrierSeal;
/// }
/// struct WrongSeal;
///
/// struct DummyMap;
/// unsafe impl OwnerForkMappingView for DummyMap {
///     fn host_base(&self) -> *mut u8 { core::ptr::null_mut() }
///     fn mark_icache_dirty(&self, _: usize, _: usize) {}
/// }
/// struct DummyBackend;
/// unsafe impl OwnerForkPhysicalBackend for DummyBackend {
///     type Pin = ();
///     type Mapping = DummyMap;
///     type NativeOwner = ();
///     fn transfer_carrier(&self) -> core::num::NonZeroU64 {
///         core::num::NonZeroU64::new(1).unwrap()
///     }
///     fn retain_extent(
///         &self,
///         _: u64,
///         _: u64,
///     ) -> Result<Option<RetainedOwnerForkExtent<(), DummyMap>>, carrick_hal::TrapError> {
///         Ok(None)
///     }
///     fn upgrade_native_owner(&self, _: u64, _: u64) -> Option<()> { None }
///     fn release_pin(&self, _: ()) {}
///     fn publish_user_executable(
///         &self,
///         _: u64,
///         _: u64,
///     ) -> Result<(), carrick_mmu_core::aarch64::PageTableError> {
///         Ok(())
///     }
/// }
///
/// fn cross_brand_backend(custody: &ForkPhysicalCustody<CarrierBrand, DummyBackend>) {
///     let _ = custody.backend(&WrongSeal);
/// }
/// ```
pub struct ForkPhysicalCustody<B: OwnerForkBrand, C: OwnerForkPhysicalBackend> {
    backend: C,
    source: RetainHostBacking,
    _brand: PhantomData<fn() -> B>,
}

impl<B: OwnerForkBrand, C: OwnerForkPhysicalBackend> ForkPhysicalCustody<B, C> {
    /// Construct a sealed owner-fork physical custody driver.
    pub fn new(_seal: &B::Seal, backend: C, source: RetainHostBacking) -> Self {
        Self {
            backend,
            source,
            _brand: PhantomData,
        }
    }

    /// Borrow the underlying carrier backend under the owning carrier's seal.
    pub fn backend(&self, _seal: &B::Seal) -> &C {
        &self.backend
    }

    /// Retain one already-published native-exec mapping as sendable process
    /// stock custody. Publication established the carrier records; this method
    /// only pins their exact generations and backing allocations.
    pub fn retain_published_exec_mapping(
        &self,
        _seal: &B::Seal,
        va: u64,
        ipa: u64,
        len: u64,
    ) -> Result<Option<BackendForkPhysicalRetention<B, C>>, TrapError> {
        let Some(end) = ipa.checked_add(len).filter(|_| len != 0) else {
            return Ok(None);
        };
        let mut cursor = ipa;
        let mut frames = PinFunnel::new(&self.backend);
        let mut native_owners = Vec::new();
        while cursor < end {
            let Some(RetainedOwnerForkExtent {
                pin,
                mapping,
                record,
            }) = self.backend.retain_extent(cursor, 1)?
            else {
                return Ok(None);
            };
            let (_, mapping) = frames.hold(pin, mapping);
            if record.host_addr != mapping.host_base() as usize || cursor < record.ipa {
                return Ok(None);
            }
            let Some(bound) = record.ipa.checked_add(record.len as u64) else {
                return Ok(None);
            };
            if bound <= cursor {
                return Ok(None);
            }
            if let Some(generation) = record.logical_owner_generation
                && let Some(owner) = self.backend.upgrade_native_owner(record.ipa, generation)
            {
                native_owners.push(owner);
            }
            cursor = bound.min(end);
        }
        Ok(Some(ForkPhysicalRetention {
            selected: PortalForkCustody::Frame {
                va,
                ipa,
                len,
                shared: false,
            },
            _frames: frames.keep(),
            _native_owners: native_owners,
            source: None,
            _brand: PhantomData,
        }))
    }
}

impl<B: OwnerForkBrand, C: OwnerForkPhysicalBackend> ForkCustody for ForkPhysicalCustody<B, C> {
    type Retention = ForkPhysicalRetention<B, C::Pin, C::Mapping, C::NativeOwner>;

    fn retain(
        &self,
        request: PortalForkRequest,
        selected: PortalForkCustody,
    ) -> Result<Option<Self::Retention>, TrapError> {
        if request.operation.carrier != self.backend.transfer_carrier() {
            return Ok(None);
        }
        match selected {
            PortalForkCustody::HostBacking { handle, generation } => Ok((self.source)(
                handle, generation,
            )
            .map(|source| ForkPhysicalRetention {
                selected,
                _frames: Vec::new(),
                _native_owners: Vec::new(),
                source: Some(source),
                _brand: PhantomData,
            })),
            PortalForkCustody::Frame {
                ipa, len, shared, ..
            } => {
                let Some(end) = ipa.checked_add(len).filter(|_| len != 0) else {
                    return Ok(None);
                };
                let mut cursor = ipa;
                let mut frames = PinFunnel::new(&self.backend);
                let mut native_owners = Vec::new();
                while cursor < end {
                    let extent = if shared {
                        self.backend.retain_shared_frame(cursor)?
                    } else {
                        self.backend.retain_extent(cursor, 1)?
                    };
                    let Some(RetainedOwnerForkExtent {
                        pin,
                        mapping,
                        record,
                    }) = extent
                    else {
                        return Ok(None);
                    };
                    let (_, mapping) = frames.hold(pin, mapping);
                    if record.host_addr != mapping.host_base() as usize || cursor < record.ipa {
                        return Ok(None);
                    }
                    let Some(bound) = record.ipa.checked_add(record.len as u64) else {
                        return Ok(None);
                    };
                    if bound <= cursor {
                        return Ok(None);
                    }
                    if let Some(generation) = record.logical_owner_generation
                        && let Some(owner) =
                            self.backend.upgrade_native_owner(record.ipa, generation)
                    {
                        native_owners.push(owner);
                    }
                    cursor = bound.min(end);
                }
                Ok(Some(ForkPhysicalRetention {
                    selected,
                    _frames: frames.keep(),
                    _native_owners: native_owners,
                    source: None,
                    _brand: PhantomData,
                }))
            }
            PortalForkCustody::StructuralCopy {
                source_ipa,
                destination_ipa,
                len,
                executable,
            } => {
                let Some(destination_end) = destination_ipa.checked_add(len) else {
                    return Ok(None);
                };
                let Some(window_end) = request
                    .kernel_control_ipa
                    .checked_add(carrick_mem::memory::LINUX_KERNEL_REGION_SIZE)
                else {
                    return Ok(None);
                };
                if len == 0
                    || len > carrick_mem::memory::LINUX_KERNEL_REGION_SIZE
                    || destination_ipa < request.kernel_control_ipa
                    || destination_end > window_end
                {
                    return Ok(None);
                }
                let mut frames = PinFunnel::new(&self.backend);
                let Some(RetainedOwnerForkExtent {
                    pin,
                    mapping,
                    record: source_record,
                }) = self.backend.retain_extent(source_ipa, len)?
                else {
                    return Ok(None);
                };
                let source_host = frames.hold(pin, mapping).1.host_base();
                let Some(RetainedOwnerForkExtent {
                    pin,
                    mapping,
                    record: destination_record,
                }) = self.backend.retain_extent(destination_ipa, len)?
                else {
                    return Ok(None);
                };
                let destination_host = frames.hold(pin, mapping).1.host_base();
                if source_record.record_id == destination_record.record_id {
                    return Ok(None);
                }
                let Some(source_end) = source_ipa.checked_add(len) else {
                    return Ok(None);
                };
                let Some(source_record_end) =
                    source_record.ipa.checked_add(source_record.len as u64)
                else {
                    return Ok(None);
                };
                let Some(destination_record_end) = destination_record
                    .ipa
                    .checked_add(destination_record.len as u64)
                else {
                    return Ok(None);
                };
                if source_record.host_addr != source_host as usize
                    || destination_record.host_addr != destination_host as usize
                    || source_ipa < source_record.ipa
                    || source_end > source_record_end
                    || destination_ipa < destination_record.ipa
                    || destination_end > destination_record_end
                {
                    return Ok(None);
                }
                let source_offset = usize::try_from(source_ipa - source_record.ipa)
                    .map_err(|_| TrapError::MappingTooLarge(len))?;
                let destination_offset = usize::try_from(destination_ipa - destination_record.ipa)
                    .map_err(|_| TrapError::MappingTooLarge(len))?;
                let len = usize::try_from(len).map_err(|_| TrapError::MappingTooLarge(len))?;
                // SAFETY: `OwnerForkPhysicalBackend`'s safety contract guarantees
                // that each pinned `(pin, mapping, record)` has a live host
                // allocation of at least `record.len` bytes at `mapping.host_base()`
                // and that distinct `record_id`s are non-overlapping. The checks
                // above verify `host_addr == mapping.host_base()` and that both
                // `[source_ipa, source_end)` and `[destination_ipa, destination_end)`
                // lie strictly within their respective `[record.ipa, record.ipa + record.len)`.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        source_host.add(source_offset),
                        destination_host.add(destination_offset),
                        len,
                    );
                    let child_bytes = std::slice::from_raw_parts_mut(
                        destination_host.add(destination_offset),
                        len,
                    );
                    clear_inherited_identity_fast_path(
                        request.kernel_control_ipa,
                        destination_ipa,
                        child_bytes,
                    );
                }
                frames.frames[1]
                    .1
                    .mark_icache_dirty(destination_offset, len);
                if executable {
                    self.backend
                        .publish_user_executable(destination_ipa, len as u64)
                        .map_err(|error| {
                            TrapError::Hypervisor(format!(
                                "owner structural executable publication failed: {error:?}"
                            ))
                        })?;
                }
                Ok(Some(ForkPhysicalRetention {
                    selected,
                    source: None,
                    _native_owners: Vec::new(),
                    _frames: frames.keep(),
                    _brand: PhantomData,
                }))
            }
        }
    }
}

/// Fail closed on the child's copied EL1 identity page before publication.
///
/// `StructuralCopy` duplicates the parent's private identity page into the
/// child's kernel-control window (`kernel_control_ipa + IDENTITY_PAGE_OFFSET`).
/// Native EL1 fork children enter EL0 directly from EL1 with their PID
/// published on `CurrentTask::visible_pid()`, without running the legacy host
/// `bootstrap_hvpatch_process_child_identity` stamper. If the child inherits
/// the parent's open `IDENTITY_OFF_SHIM_ENABLED` gate and `IDENTITY_OFF_PID`,
/// the EL1 vector shim answers `SYS_getpid` with the parent's PID before
/// entering `carrick_el1_syscall`. Zeroing the identity header in the child's
/// copy closes the stale fast path (both getpid and raw clock) and resets the
/// child's shim-syscall counter while leaving the parent's page untouched.
fn clear_inherited_identity_fast_path(
    kernel_control_ipa: u64,
    destination_ipa: u64,
    destination: &mut [u8],
) {
    use carrick_mem::memory::{
        IDENTITY_OFF_CLOCK_GATE, IDENTITY_OFF_PID, IDENTITY_OFF_SHIM_ENABLED,
        IDENTITY_OFF_SHIM_SYSCALLS, LINUX_IDENTITY_PAGE_BASE, LINUX_KERNEL_REGION_BASE,
    };

    const IDENTITY_PAGE_OFFSET: u64 = LINUX_IDENTITY_PAGE_BASE - LINUX_KERNEL_REGION_BASE;
    let Some(identity_ipa) = kernel_control_ipa.checked_add(IDENTITY_PAGE_OFFSET) else {
        return;
    };
    let Some(destination_end) = destination_ipa.checked_add(destination.len() as u64) else {
        return;
    };
    for (field_offset, field_len) in [
        (IDENTITY_OFF_PID, 4_u64),
        (IDENTITY_OFF_SHIM_ENABLED, 4_u64),
        (IDENTITY_OFF_SHIM_SYSCALLS, 8_u64),
        (IDENTITY_OFF_CLOCK_GATE, 4_u64),
    ] {
        let Some(field_start) = identity_ipa.checked_add(field_offset) else {
            continue;
        };
        let Some(field_end) = field_start.checked_add(field_len) else {
            continue;
        };
        let overlap_start = destination_ipa.max(field_start);
        let overlap_end = destination_end.min(field_end);
        if overlap_start < overlap_end {
            let start = (overlap_start - destination_ipa) as usize;
            let end = (overlap_end - destination_ipa) as usize;
            destination[start..end].fill(0);
        }
    }
}

/// Offline child table-arena resolver backed by retained
/// [`StructuralArenaOwner`]s.
///
/// Construction requires the owning carrier's `&B::Seal`:
///
/// ```compile_fail,E0451
/// use carrick_aarch64::owner_fork::{ForkTableResolver, OwnerForkBrand, StructuralArenaOwner};
///
/// enum ForeignBrand {}
/// struct ForeignSeal;
/// unsafe impl OwnerForkBrand for ForeignBrand {
///     type Seal = ForeignSeal;
/// }
///
/// struct DummyArena;
/// unsafe impl StructuralArenaOwner for DummyArena {
///     fn physical_ipa(&self) -> u64 { 0 }
///     fn physical_size(&self) -> usize { 0 }
///     fn ptr(&self) -> *mut u8 { core::ptr::null_mut() }
/// }
///
/// let _ = ForkTableResolver::<ForeignBrand, DummyArena> {
///     owners: Vec::new(),
///     _brand: core::marker::PhantomData,
/// };
/// ```
///
/// ```compile_fail,E0308
/// use carrick_aarch64::owner_fork::{ForkTableResolver, OwnerForkBrand, StructuralArenaOwner};
///
/// enum CarrierBrand {}
/// struct CarrierSeal;
/// unsafe impl OwnerForkBrand for CarrierBrand {
///     type Seal = CarrierSeal;
/// }
/// struct WrongSeal;
///
/// struct DummyArena;
/// unsafe impl StructuralArenaOwner for DummyArena {
///     fn physical_ipa(&self) -> u64 { 0 }
///     fn physical_size(&self) -> usize { 0 }
///     fn ptr(&self) -> *mut u8 { core::ptr::null_mut() }
/// }
///
/// let _ = ForkTableResolver::<CarrierBrand, DummyArena>::new(&WrongSeal, Vec::new());
/// ```
pub struct ForkTableResolver<B: OwnerForkBrand, S: StructuralArenaOwner> {
    owners: Vec<Arc<S>>,
    _brand: PhantomData<fn() -> B>,
}

impl<B: OwnerForkBrand, S: StructuralArenaOwner> ForkTableResolver<B, S> {
    /// Construct a sealed resolver over retained child structural arenas.
    pub fn new(_seal: &B::Seal, owners: Vec<Arc<S>>) -> Self {
        Self {
            owners,
            _brand: PhantomData,
        }
    }
}

// SAFETY: strong structural owners retain each checked physical table extent.
unsafe impl<B: OwnerForkBrand, S: StructuralArenaOwner> carrick_mmu_core::aarch64::HostArenaResolver
    for ForkTableResolver<B, S>
{
    fn host_ptr_for_range(&self, base: u64, len: usize) -> Option<*mut u8> {
        self.owners.iter().find_map(|owner| {
            let offset = base.checked_sub(owner.physical_ipa())?;
            let offset = usize::try_from(offset).ok()?;
            (offset.checked_add(len)? <= owner.physical_size())
                .then(|| owner.ptr().wrapping_add(offset))
        })
    }

    fn publish_user_executable(
        &self,
        _output: u64,
        _len: u64,
    ) -> Result<(), carrick_mmu_core::aarch64::PageTableError> {
        Err(carrick_mmu_core::aarch64::PageTableError::GuestOwnsLiveDescriptors)
    }

    fn host_ptr_for_base(&self, base: u64) -> Option<*mut u8> {
        self.host_ptr_for_range(base, 0)
    }

    fn host_const_ptr_for_range(&self, base: u64, len: usize) -> Option<*const u8> {
        self.host_ptr_for_range(base, len)
            .map(|pointer| pointer.cast_const())
    }

    fn host_const_ptr_for_base(&self, base: u64) -> Option<*const u8> {
        self.host_const_ptr_for_range(base, 0)
    }
}

/// Derive the inherited shared-file futex identity and byte offset for a
/// physical slice at `physical_offset` inside `backing`.
pub fn inherited_futex_identity(
    backing: InventoryBackingIdentity,
    physical_offset: u64,
) -> Result<(Option<carrick_guest_mem::SharedFutexFileIdentity>, u64), TrapError> {
    match backing {
        InventoryBackingIdentity::SharedFile {
            device,
            inode,
            offset,
            ..
        } => {
            let offset = offset.checked_add(physical_offset).ok_or_else(|| {
                TrapError::Hypervisor("owner fork shared-file offset overflow".into())
            })?;
            Ok((
                Some(carrick_guest_mem::SharedFutexFileIdentity { device, inode }),
                offset,
            ))
        }
        _ => Ok((None, 0)),
    }
}

/// Validate the child physical root-slot capacity supplied in a
/// [`carrick_hal::ProcessForkRequest`] and construct its exact
/// [`PortalForkTableArena`].
pub fn validate_owner_fork_request_capacity(
    request: &carrick_hal::ProcessForkRequest,
) -> Result<PortalForkTableArena, TrapError> {
    const ARENA: u64 = 2 * 1024 * 1024;
    let root = request.child_ttbr0 & 0x0000_ffff_ffff_f000;
    let slot_end = request
        .root_slot_base
        .checked_add(request.root_slot_size)
        .ok_or(TrapError::MappingOverflow {
            guest_start: request.root_slot_base,
            mapped_size: request.root_slot_size,
        })?;
    if request.shares_mm()
        || request.root_slot_size != ARENA
        || !request.root_slot_base.is_multiple_of(ARENA)
        || root < request.root_slot_base
        || root >= slot_end
    {
        return Err(TrapError::Hypervisor(
            "owner child physical root capacity is invalid".into(),
        ));
    }
    PortalForkTableArena::new(root, slot_end - root)
        .ok_or_else(|| TrapError::Hypervisor("owner child table capacity is malformed".into()))
}

/// Verify that a [`PortalForkCompletion`] matches the prepared child table
/// arena, control IPA, child MM, and parent MM.
pub fn validate_owner_fork_completion_identity(
    tables: PortalForkTableArena,
    control: u64,
    request: &carrick_hal::ProcessForkRequest,
    completion: PortalForkCompletion,
) -> Result<(), TrapError> {
    if completion.request.child_tables != tables
        || completion.request.kernel_control_ipa != control
        || completion.request.child_mm.raw() != request.plan.child_mm()
        || completion.request.operation.mm.raw() != request.plan.parent_mm()
    {
        return Err(TrapError::Hypervisor(
            "physical Fork completion identity differs from prepared capacity".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use carrick_mmu_core::aarch64::HostArenaResolver;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    enum TestBrand {}
    struct TestSeal;
    unsafe impl OwnerForkBrand for TestBrand {
        type Seal = TestSeal;
    }

    struct VecArena {
        ipa: u64,
        bytes: parking_lot::Mutex<Vec<u8>>,
        dirty_ranges: parking_lot::Mutex<Vec<(usize, usize)>>,
    }

    impl VecArena {
        fn new(ipa: u64, fill: u8, len: usize) -> Arc<Self> {
            Arc::new(Self {
                ipa,
                bytes: parking_lot::Mutex::new(vec![fill; len]),
                dirty_ranges: parking_lot::Mutex::new(Vec::new()),
            })
        }

        fn ptr_raw(&self) -> *mut u8 {
            self.bytes.lock().as_mut_ptr()
        }

        fn len(&self) -> usize {
            self.bytes.lock().len()
        }
    }

    unsafe impl StructuralArenaOwner for VecArena {
        fn physical_ipa(&self) -> u64 {
            self.ipa
        }
        fn physical_size(&self) -> usize {
            self.len()
        }
        fn ptr(&self) -> *mut u8 {
            self.ptr_raw()
        }
    }

    unsafe impl OwnerForkMappingView for VecArena {
        fn host_base(&self) -> *mut u8 {
            self.ptr_raw()
        }
        fn mark_icache_dirty(&self, offset: usize, len: usize) {
            self.dirty_ranges.lock().push((offset, len));
        }
    }

    struct TestBackend {
        carrier: NonZeroU64,
        extents: Vec<(u64, Arc<VecArena>, Option<u64>)>,
        native_upgrades: AtomicUsize,
        published_exec: AtomicBool,
    }

    unsafe impl OwnerForkPhysicalBackend for TestBackend {
        type Pin = u64;
        type Mapping = Arc<VecArena>;
        type NativeOwner = (u64, u64);

        fn transfer_carrier(&self) -> NonZeroU64 {
            self.carrier
        }

        fn retain_extent(
            &self,
            ipa: u64,
            len: u64,
        ) -> Result<Option<RetainedOwnerForkExtent<Self::Pin, Self::Mapping>>, TrapError> {
            let end = ipa.checked_add(len).unwrap();
            for (record_id, arena, logical_gen) in &self.extents {
                let arena_end = arena.ipa + arena.len() as u64;
                if ipa >= arena.ipa && end <= arena_end {
                    return Ok(Some(RetainedOwnerForkExtent {
                        pin: *record_id,
                        mapping: Arc::clone(arena),
                        record: OwnerForkRecordSnapshot {
                            record_id: carrick_core_abi::mm::custody::CarrierStage2RecordId(
                                *record_id,
                            ),
                            ipa: arena.ipa,
                            len: arena.len(),
                            host_addr: arena.ptr_raw() as usize,
                            perms: 7,
                            logical_owner_generation: *logical_gen,
                        },
                    }));
                }
            }
            Ok(None)
        }

        fn upgrade_native_owner(&self, ipa: u64, generation: u64) -> Option<Self::NativeOwner> {
            self.native_upgrades.fetch_add(1, Ordering::SeqCst);
            Some((ipa, generation))
        }

        fn release_pin(&self, _: u64) {}

        fn publish_user_executable(
            &self,
            _ipa: u64,
            _len: u64,
        ) -> Result<(), carrick_mmu_core::aarch64::PageTableError> {
            self.published_exec.store(true, Ordering::SeqCst);
            Ok(())
        }
    }

    fn sample_request(carrier: u64, control_ipa: u64) -> PortalForkRequest {
        PortalForkRequest {
            operation: carrick_el1_abi::PortalOperation {
                carrier: NonZeroU64::new(carrier).unwrap(),
                mm: carrick_el1_abi::ReservationMm::new(2).unwrap(),
                incarnation: NonZeroU64::new(3).unwrap(),
                sequence: NonZeroU64::new(4).unwrap(),
            },
            parent_generation: carrick_el1_abi::ReservationGeneration::new(5).unwrap(),
            child_mm: carrick_el1_abi::ReservationMm::new(6).unwrap(),
            kernel_control_ipa: control_ipa,
            child_tables: PortalForkTableArena::new(0x0000_0008_0020_0000, 0x20_0000).unwrap(),
            parent_tables: PortalForkTableArena::new(0x0000_0008_0040_0000, 0x20_0000).unwrap(),
        }
    }

    struct Source(carrick_el1_abi::HostBackingIdentity);
    impl carrick_hal::fork_stock::HostBackingRetention for Source {
        fn identity(&self) -> carrick_el1_abi::HostBackingIdentity {
            self.0
        }
        fn read(
            &self,
            _: carrick_hal::fork_stock::HostBackingRead,
        ) -> Result<Vec<u8>, carrick_hal::fork_stock::HostBackingReadError> {
            Err(carrick_hal::fork_stock::HostBackingReadError::Unavailable)
        }
    }

    fn identity(handle: u64, generation: u64) -> carrick_el1_abi::HostBackingIdentity {
        carrick_el1_abi::HostBackingIdentity::new(
            NonZeroU64::new(handle).unwrap(),
            NonZeroU64::new(generation).unwrap(),
            0,
        )
    }

    /// A child's custody, built from rows the production
    /// [`ForkPhysicalCustody::retain`] retained in the guest's (unsorted)
    /// selection order, finds the private frame row covering a page in VA
    /// order; a shared row, a host backing, a page past a row's end and a
    /// page below every row find none. Its fork sources are the inherited
    /// host backings plus what was bound after birth (#4102 L6a-1, moved
    /// from `carrick-vmm-hvf`).
    #[test]
    fn native_child_physical_orders_rows_and_finds_the_private_frame_covering_a_page() {
        let arena_ipa = 0x0000_0004_1000_0000;
        let arena = VecArena::new(arena_ipa, 0x5a, 0x10000);
        let backend = TestBackend {
            carrier: NonZeroU64::new(9).unwrap(),
            extents: vec![(101, Arc::clone(&arena), None)],
            native_upgrades: AtomicUsize::new(0),
            published_exec: AtomicBool::new(false),
        };
        let inherited_source: Arc<dyn carrick_hal::fork_stock::HostBackingRetention> =
            Arc::new(Source(identity(0x51, 0x61)));
        let retained_source = Arc::clone(&inherited_source);
        let custody = ForkPhysicalCustody::<TestBrand, TestBackend>::new(
            &TestSeal,
            backend,
            Arc::new(move |handle, generation| {
                (handle.get() == 0x51 && generation.get() == 0x61)
                    .then(|| Arc::clone(&retained_source))
            }),
        );
        let request = sample_request(9, arena_ipa);
        let frame = |va: u64, offset: u64, len: u64, shared: bool| PortalForkCustody::Frame {
            va,
            ipa: arena_ipa + offset,
            len,
            shared,
        };
        // Selection order is the guest's, not VA order.
        let selected = [
            frame(0x9000_0000, 0x8000, 0x1800, false),
            PortalForkCustody::HostBacking {
                handle: NonZeroU64::new(0x51).unwrap(),
                generation: NonZeroU64::new(0x61).unwrap(),
            },
            frame(0x7000_0000, 0x4000, 0x2000, true),
            frame(0x5000_0000, 0, 0x3000, false),
        ];
        let rows = selected
            .iter()
            .map(|selected| custody.retain(request, *selected).unwrap().unwrap())
            .collect();
        let mut physical =
            NativeChildPhysical::<TestBrand, u64, Arc<VecArena>, (u64, u64)>::new(&TestSeal, rows);

        let at = |va: u64| carrick_guest_arch::UserVa::new(va);
        for (va, expected, why) in [
            (0x5000_0000, Some(selected[3]), "first page"),
            (0x5000_2000, Some(selected[3]), "last whole page"),
            (0x5000_3000, None, "past the row's end"),
            (0x4fff_f000, None, "below every row"),
            (0x7000_0000, None, "a shared row"),
            (0x9000_0000, Some(selected[0]), "a row's first page"),
            (0x9000_1000, None, "a page the row ends inside"),
            (0xffff_0000, None, "above every frame row"),
        ] {
            assert_eq!(physical.inherited_frame(at(va)), expected, "{why}");
        }

        assert_eq!(physical.fork_sources().len(), 1, "the inherited backing");
        assert!(
            physical
                .fork_sources()
                .retain(identity(0x51, 0x61), || None)
                .is_some()
        );
        physical
            .sources_mut()
            .inherit(Arc::new(Source(identity(0x52, 0x62))));
        assert_eq!(
            physical.fork_sources().len(),
            2,
            "a source bound after birth"
        );
        assert!(
            physical
                .sources()
                .retain(identity(0x52, 0x62), || None)
                .is_some()
        );
    }

    /// The first supply creates the child's grants under its owner, and a
    /// later one reuses them and the one rollback every supply shares.
    #[test]
    fn native_child_physical_supply_reuses_one_grant_set_and_rollback() {
        use carrick_hal::physical_grants::{NativePreparedSupplyCustody, NativeSupplyCustody};
        let mut physical =
            NativeChildPhysical::<TestBrand, u64, Arc<VecArena>, (u64, u64)>::empty(&TestSeal);
        assert!(physical.supplied().is_none());
        assert!(physical.supplied_grants().is_none());
        let owner = carrick_hal::GuestFrameOwner {
            native_mm: carrick_guest_arch::MmGeneration::new(NonZeroU64::new(6).unwrap()),
            root_generation: carrick_guest_arch::ContextGeneration::new(
                NonZeroU64::new(7).unwrap(),
            ),
        };
        let other = carrick_hal::GuestFrameOwner {
            native_mm: carrick_guest_arch::MmGeneration::new(NonZeroU64::new(8).unwrap()),
            ..owner
        };
        let (grants, first) = physical.prepared_supply(owner);
        assert_eq!(grants.owner(), owner);
        let (grants, second) = physical.prepared_supply(other);
        assert_eq!(grants.owner(), owner, "one grant set per child");
        assert!(Arc::ptr_eq(&first, &second));
        assert!(Arc::ptr_eq(&first, physical.rollback()));
        assert_eq!(physical.supplied_grants().unwrap().owner(), owner);
    }

    #[test]
    fn owner_fork_retains_file_futex_identity_across_physical_slices() {
        let backing = InventoryBackingIdentity::SharedFile {
            device: 71,
            inode: 72,
            offset: 0x8000,
            length: 0x4000,
        };
        let (identity, offset) = inherited_futex_identity(backing, 0x104).unwrap();
        let expected = carrick_guest_mem::SharedFutexFileIdentity {
            device: 71,
            inode: 72,
        };
        assert_eq!(identity, Some(expected));
        assert_eq!(offset, 0x8104);
        let shifted = InventoryBackingIdentity::SharedFile {
            device: 71,
            inode: 72,
            offset: 0x8100,
            length: 0x100,
        };
        assert_eq!(
            inherited_futex_identity(shifted, 4).unwrap(),
            (identity, offset)
        );
        assert_eq!(
            inherited_futex_identity(InventoryBackingIdentity::SharedAnon(71), 0x104).unwrap(),
            (None, 0)
        );
        let overflow = InventoryBackingIdentity::SharedFile {
            device: 71,
            inode: 72,
            offset: u64::MAX,
            length: 4,
        };
        assert!(inherited_futex_identity(overflow, 1).is_err());
    }

    #[test]
    fn fork_physical_custody_retains_frame_and_structural_copy_and_rejects_mismatched_carrier() {
        let src_ipa = 0x0000_0004_1000_0000;
        let dst_ipa = 0x0000_0004_2000_0000;
        let src = VecArena::new(src_ipa, 0x5a, 0x4000);
        let dst = VecArena::new(dst_ipa, 0x00, 0x4000);
        let backend = TestBackend {
            carrier: NonZeroU64::new(9).unwrap(),
            extents: vec![
                (101, Arc::clone(&src), Some(42)),
                (202, Arc::clone(&dst), None),
            ],
            native_upgrades: AtomicUsize::new(0),
            published_exec: AtomicBool::new(false),
        };
        let custody = ForkPhysicalCustody::<TestBrand, TestBackend>::new(
            &TestSeal,
            backend,
            Arc::new(|_, _| None),
        );

        // Wrong carrier is rejected.
        let wrong_req = sample_request(8, dst_ipa);
        assert!(
            custody
                .retain(
                    wrong_req,
                    PortalForkCustody::Frame {
                        va: 0x4000,
                        ipa: src_ipa,
                        len: 4096,
                        shared: false,
                    }
                )
                .unwrap()
                .is_none()
        );

        // Matching carrier retains Frame and upgrades native owner.
        let req = sample_request(9, dst_ipa);
        let frame_pin = custody
            .retain(
                req,
                PortalForkCustody::Frame {
                    va: 0x4000,
                    ipa: src_ipa,
                    len: 0x2000,
                    shared: false,
                },
            )
            .unwrap()
            .expect("frame retained");
        assert_eq!(
            custody
                .backend(&TestSeal)
                .native_upgrades
                .load(Ordering::SeqCst),
            1
        );
        assert!(frame_pin.retained_host_backing().is_none());

        // StructuralCopy copies bytes, marks icache dirty, and publishes executable.
        let copy_pin = custody
            .retain(
                req,
                PortalForkCustody::StructuralCopy {
                    source_ipa: src_ipa + 0x1000,
                    destination_ipa: dst_ipa + 0x1000,
                    len: 0x1000,
                    executable: true,
                },
            )
            .unwrap()
            .expect("structural copy retained");
        assert!(matches!(
            copy_pin.selected(),
            PortalForkCustody::StructuralCopy {
                executable: true,
                ..
            }
        ));
        assert!(dst.bytes.lock()[0x1000..0x2000].iter().all(|&b| b == 0x5a));
        assert!(dst.bytes.lock()[0..0x1000].iter().all(|&b| b == 0x00));
        assert_eq!(*dst.dirty_ranges.lock(), vec![(0x1000, 0x1000)]);
        assert!(
            custody
                .backend(&TestSeal)
                .published_exec
                .load(Ordering::SeqCst)
        );

        // Same record_id copy is refused.
        assert!(
            custody
                .retain(
                    req,
                    PortalForkCustody::StructuralCopy {
                        source_ipa: dst_ipa,
                        destination_ipa: dst_ipa + 0x1000,
                        len: 0x1000,
                        executable: false,
                    },
                )
                .unwrap()
                .is_none()
        );

        // Out-of-window destination is refused.
        assert!(
            custody
                .retain(
                    req,
                    PortalForkCustody::StructuralCopy {
                        source_ipa: src_ipa,
                        destination_ipa: src_ipa,
                        len: 0x1000,
                        executable: false,
                    },
                )
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn owner_selected_same_va_in_two_mms_retains_exact_physical_frames() {
        let ipa_a = 0x00a0_9010_0000;
        let ipa_b = ipa_a + 0x4000;
        let arena_a = VecArena::new(ipa_a, 0x41, 0x4000);
        let arena_b = VecArena::new(ipa_b, 0x42, 0x4000);
        let backend = TestBackend {
            carrier: NonZeroU64::new(11).unwrap(),
            extents: vec![
                (1, Arc::clone(&arena_a), None),
                (2, Arc::clone(&arena_b), None),
            ],
            native_upgrades: AtomicUsize::new(0),
            published_exec: AtomicBool::new(false),
        };
        let custody = ForkPhysicalCustody::<TestBrand, TestBackend>::new(
            &TestSeal,
            backend,
            Arc::new(|_, _| None),
        );
        let mut req_a = sample_request(11, 0x600000);
        req_a.operation.mm = carrick_el1_abi::ReservationMm::new(1).unwrap();
        let mut req_b = sample_request(11, 0x600000);
        req_b.operation.mm = carrick_el1_abi::ReservationMm::new(2).unwrap();

        let a = custody
            .retain(
                req_a,
                PortalForkCustody::Frame {
                    va: 0x7000,
                    ipa: ipa_a,
                    len: 4096,
                    shared: false,
                },
            )
            .unwrap()
            .expect("mm 1 frame retained");
        let b = custody
            .retain(
                req_b,
                PortalForkCustody::Frame {
                    va: 0x7000,
                    ipa: ipa_b,
                    len: 4096,
                    shared: false,
                },
            )
            .unwrap()
            .expect("mm 2 frame retained");
        assert_eq!(a.retained_frames(&TestSeal).len(), 1);
        assert_eq!(b.retained_frames(&TestSeal).len(), 1);
        // SAFETY: each exact record pin keeps its allocation alive.
        unsafe {
            assert_eq!(*a.retained_frames(&TestSeal)[0].1.host_base(), 0x41);
            assert_eq!(*b.retained_frames(&TestSeal)[0].1.host_base(), 0x42);
        }

        // A block receipt spans physical records; custody follows records
        // rather than assuming one allocation per owner-selected leaf.
        let both = custody
            .retain(
                req_a,
                PortalForkCustody::Frame {
                    va: 0x10000,
                    ipa: ipa_a,
                    len: 0x8000,
                    shared: false,
                },
            )
            .unwrap()
            .expect("multi-record block retained");
        assert_eq!(both.retained_frames(&TestSeal).len(), 2);
        assert_eq!(both.retained_frames(&TestSeal)[0].0, 1);
        assert_eq!(both.retained_frames(&TestSeal)[1].0, 2);
    }

    #[test]
    fn fork_physical_custody_refuses_uncovered_or_mismatched_host_addr_structural_copy() {
        #[derive(Clone, Copy)]
        enum Tamper {
            SourceIpaPastStart,
            SourceRecordTooShort,
            DestinationIpaPastStart,
            DestinationRecordTooShort,
            SourceHostAddrMismatch,
            DestinationHostAddrMismatch,
        }

        struct TamperedBackend {
            carrier: NonZeroU64,
            src_ipa: u64,
            dst_ipa: u64,
            src: Arc<VecArena>,
            dst: Arc<VecArena>,
            tamper: Tamper,
        }

        // SAFETY: test-only backend intentionally returning tampered snapshots
        // to witness that neutral `ForkPhysicalCustody::retain` rejects
        // out-of-range or `host_addr`-mismatched records before any pointer
        // arithmetic or `copy_nonoverlapping`.
        unsafe impl OwnerForkPhysicalBackend for TamperedBackend {
            type Pin = u64;
            type Mapping = Arc<VecArena>;
            type NativeOwner = ();

            fn transfer_carrier(&self) -> NonZeroU64 {
                self.carrier
            }

            fn retain_extent(
                &self,
                ipa: u64,
                _len: u64,
            ) -> Result<Option<RetainedOwnerForkExtent<Self::Pin, Self::Mapping>>, TrapError>
            {
                let (record_id, arena, is_src) = if ipa >= self.src_ipa && ipa < self.dst_ipa {
                    (101_u64, Arc::clone(&self.src), true)
                } else {
                    (202_u64, Arc::clone(&self.dst), false)
                };
                let mut record = OwnerForkRecordSnapshot {
                    record_id: carrick_core_abi::mm::custody::CarrierStage2RecordId(record_id),
                    ipa: arena.ipa,
                    len: arena.len(),
                    host_addr: arena.ptr_raw() as usize,
                    perms: 7,
                    logical_owner_generation: None,
                };
                match (self.tamper, is_src) {
                    (Tamper::SourceIpaPastStart, true) => record.ipa += 0x2000,
                    (Tamper::SourceRecordTooShort, true) => record.len = 0x1000,
                    (Tamper::DestinationIpaPastStart, false) => record.ipa += 0x2000,
                    (Tamper::DestinationRecordTooShort, false) => record.len = 0x1000,
                    (Tamper::SourceHostAddrMismatch, true) => {
                        record.host_addr = record.host_addr.wrapping_add(0x1000);
                    }
                    (Tamper::DestinationHostAddrMismatch, false) => {
                        record.host_addr = record.host_addr.wrapping_add(0x1000);
                    }
                    _ => {}
                }
                Ok(Some(RetainedOwnerForkExtent {
                    pin: record_id,
                    mapping: arena,
                    record,
                }))
            }

            fn upgrade_native_owner(&self, _ipa: u64, _generation: u64) -> Option<()> {
                None
            }

            fn release_pin(&self, _: u64) {}

            fn publish_user_executable(
                &self,
                _ipa: u64,
                _len: u64,
            ) -> Result<(), carrick_mmu_core::aarch64::PageTableError> {
                Ok(())
            }
        }

        let src_ipa = 0x0000_0004_1000_0000;
        let dst_ipa = 0x0000_0004_2000_0000;
        let req = sample_request(9, dst_ipa);
        for tamper in [
            Tamper::SourceIpaPastStart,
            Tamper::SourceRecordTooShort,
            Tamper::DestinationIpaPastStart,
            Tamper::DestinationRecordTooShort,
            Tamper::SourceHostAddrMismatch,
            Tamper::DestinationHostAddrMismatch,
        ] {
            let src = VecArena::new(src_ipa, 0x5a, 0x4000);
            let dst = VecArena::new(dst_ipa, 0x00, 0x4000);
            let backend = TamperedBackend {
                carrier: NonZeroU64::new(9).unwrap(),
                src_ipa,
                dst_ipa,
                src: Arc::clone(&src),
                dst: Arc::clone(&dst),
                tamper,
            };
            let custody = ForkPhysicalCustody::<TestBrand, TamperedBackend>::new(
                &TestSeal,
                backend,
                Arc::new(|_, _| None),
            );
            let retained = custody
                .retain(
                    req,
                    PortalForkCustody::StructuralCopy {
                        source_ipa: src_ipa + 0x1000,
                        destination_ipa: dst_ipa + 0x1000,
                        len: 0x2000,
                        executable: false,
                    },
                )
                .unwrap();
            assert!(retained.is_none());
            assert!(dst.bytes.lock().iter().all(|&b| b == 0x00));
            assert!(dst.dirty_ranges.lock().is_empty());
        }
    }

    #[test]
    fn fork_table_resolver_checks_bounds_and_refuses_live_executable_publication() {
        let ipa = 0x0000_0008_4000_0000;
        let arena = VecArena::new(ipa, 0x33, 0x4000);
        let resolver =
            ForkTableResolver::<TestBrand, VecArena>::new(&TestSeal, vec![Arc::clone(&arena)]);
        assert_eq!(
            resolver.host_ptr_for_range(ipa + 0x1000, 0x3000),
            Some(arena.ptr_raw().wrapping_add(0x1000))
        );
        assert_eq!(resolver.host_ptr_for_range(ipa + 0x1000, 0x3001), None);
        assert_eq!(resolver.host_ptr_for_range(ipa - 1, 1), None);
        assert_eq!(
            resolver.publish_user_executable(ipa, 0x1000),
            Err(carrick_mmu_core::aarch64::PageTableError::GuestOwnsLiveDescriptors)
        );
    }

    /// What [`LedgerBackend`] answers for the page at one IPA.
    #[derive(Clone, Copy, PartialEq)]
    enum Answer {
        Pin,
        Absent,
        Fail,
        WrongHost,
    }

    /// A backend that mints a distinct pin per `retain_extent` and keeps
    /// the set it has minted and not taken back, so a witness can tell a
    /// kept pin from a lost one (#4120 review P0). Every page is one 4 KiB
    /// record; `same_record` makes every record one id.
    struct LedgerBackend {
        carrier: NonZeroU64,
        pages: Vec<(u64, Arc<VecArena>, Answer)>,
        same_record: bool,
        publish_fails: bool,
        next: AtomicUsize,
        live: parking_lot::Mutex<Vec<u64>>,
    }

    impl LedgerBackend {
        fn new(base: u64, answers: &[Answer]) -> Self {
            Self {
                carrier: NonZeroU64::new(9).unwrap(),
                pages: answers
                    .iter()
                    .enumerate()
                    .map(|(n, answer)| {
                        let ipa = base + n as u64 * 0x1000;
                        (ipa, VecArena::new(ipa, 0x40 + n as u8, 0x1000), *answer)
                    })
                    .collect(),
                same_record: false,
                publish_fails: false,
                next: AtomicUsize::new(0x51),
                live: parking_lot::Mutex::new(Vec::new()),
            }
        }

        fn live(&self) -> Vec<u64> {
            self.live.lock().clone()
        }
    }

    // SAFETY: test-only; every record is one live `VecArena` whose host base
    // is the mapping's, except `WrongHost`, which the custody must refuse.
    unsafe impl OwnerForkPhysicalBackend for LedgerBackend {
        type Pin = u64;
        type Mapping = Arc<VecArena>;
        type NativeOwner = ();

        fn transfer_carrier(&self) -> NonZeroU64 {
            self.carrier
        }

        fn retain_extent(
            &self,
            ipa: u64,
            len: u64,
        ) -> Result<Option<RetainedOwnerForkExtent<u64, Arc<VecArena>>>, TrapError> {
            let Some((base, arena, answer)) = self
                .pages
                .iter()
                .find(|(base, _, _)| ipa >= *base && ipa + len <= base + 0x1000)
            else {
                return Ok(None);
            };
            match answer {
                Answer::Absent => return Ok(None),
                Answer::Fail => return Err(TrapError::Hypervisor("retain failed".into())),
                Answer::Pin | Answer::WrongHost => {}
            }
            let pin = self.next.fetch_add(1, Ordering::SeqCst) as u64;
            self.live.lock().push(pin);
            let host = arena.ptr_raw() as usize;
            Ok(Some(RetainedOwnerForkExtent {
                pin,
                mapping: Arc::clone(arena),
                record: OwnerForkRecordSnapshot {
                    record_id: carrick_core_abi::mm::custody::CarrierStage2RecordId(
                        if self.same_record { 1 } else { *base },
                    ),
                    ipa: *base,
                    len: 0x1000,
                    host_addr: if *answer == Answer::WrongHost {
                        host + 0x1000
                    } else {
                        host
                    },
                    perms: 7,
                    logical_owner_generation: None,
                },
            }))
        }

        fn upgrade_native_owner(&self, _: u64, _: u64) -> Option<()> {
            None
        }

        fn release_pin(&self, pin: u64) {
            let mut live = self.live.lock();
            let at = live
                .iter()
                .position(|held| *held == pin)
                .expect("a pin the backend never minted, or released twice");
            live.remove(at);
        }

        fn publish_user_executable(
            &self,
            _: u64,
            _: u64,
        ) -> Result<(), carrick_mmu_core::aarch64::PageTableError> {
            if self.publish_fails {
                Err(carrick_mmu_core::aarch64::PageTableError::BadAddress)
            } else {
                Ok(())
            }
        }
    }

    /// The venue a kept retention releases into: the same ledger.
    struct LedgerVenue<'b>(&'b LedgerBackend);

    impl OwnerForkPinRelease<u64> for LedgerVenue<'_> {
        fn release_pin(&mut self, pin: u64) {
            OwnerForkPhysicalBackend::release_pin(self.0, pin);
        }
    }

    const LEDGER_BASE: u64 = 0x0000_0004_8000_0000;

    fn ledger_custody(backend: LedgerBackend) -> ForkPhysicalCustody<TestBrand, LedgerBackend> {
        ForkPhysicalCustody::new(&TestSeal, backend, Arc::new(|_, _| None))
    }

    fn frame(len: u64) -> PortalForkCustody {
        PortalForkCustody::Frame {
            va: 0x7f00_0000_0000,
            ipa: LEDGER_BASE,
            len,
            shared: false,
        }
    }

    /// #4120 review P0: a retention refused or failed after it pinned
    /// hands every pin it took back to the backend, on every early exit of
    /// `retain` (`Frame` and `StructuralCopy`) and
    /// `retain_published_exec_mapping`; a kept one keeps them all until its
    /// sealed release.
    #[test]
    fn fork_physical_custody_hands_back_every_pin_it_does_not_keep() {
        use Answer::{Absent, Fail, Pin, WrongHost};
        let request = sample_request(9, LEDGER_BASE + 0x10_0000);

        // A `Frame` row whose third page is absent, fails, or names another
        // host base: the first two pins come back.
        for (third, refused) in [(Absent, true), (Fail, false), (WrongHost, true)] {
            let custody = ledger_custody(LedgerBackend::new(LEDGER_BASE, &[Pin, Pin, third]));
            match custody.retain(request, frame(0x3000)) {
                Ok(None) => assert!(refused),
                Err(_) => assert!(!refused),
                Ok(Some(_)) => panic!("a row with a bad page was retained"),
            }
            assert_eq!(
                custody.backend(&TestSeal).live(),
                Vec::<u64>::new(),
                "a refused Frame row kept a pin"
            );
            let published = custody.retain_published_exec_mapping(
                &TestSeal,
                0x7f00_0000_0000,
                LEDGER_BASE,
                0x3000,
            );
            assert!(!matches!(published, Ok(Some(_))));
            assert_eq!(
                custody.backend(&TestSeal).live(),
                Vec::<u64>::new(),
                "a refused exec mapping kept a pin"
            );
        }

        // A structural copy whose destination is absent, or that names one
        // record twice, or whose executable publication fails.
        let copy = |executable| PortalForkCustody::StructuralCopy {
            source_ipa: LEDGER_BASE,
            destination_ipa: LEDGER_BASE + 0x1000,
            len: 0x1000,
            executable,
        };
        let request = sample_request(9, LEDGER_BASE + 0x1000);
        let custody = ledger_custody(LedgerBackend::new(LEDGER_BASE, &[Pin, Absent]));
        assert!(matches!(custody.retain(request, copy(false)), Ok(None)));
        assert_eq!(
            custody.backend(&TestSeal).live(),
            Vec::<u64>::new(),
            "a copy without a destination kept its source pin"
        );
        let mut backend = LedgerBackend::new(LEDGER_BASE, &[Pin, Pin]);
        backend.same_record = true;
        let custody = ledger_custody(backend);
        assert!(matches!(custody.retain(request, copy(false)), Ok(None)));
        assert_eq!(
            custody.backend(&TestSeal).live(),
            Vec::<u64>::new(),
            "a copy over one record kept its pins"
        );
        let mut backend = LedgerBackend::new(LEDGER_BASE, &[Pin, Pin]);
        backend.publish_fails = true;
        let custody = ledger_custody(backend);
        assert!(custody.retain(request, copy(true)).is_err());
        assert_eq!(
            custody.backend(&TestSeal).live(),
            Vec::<u64>::new(),
            "a copy whose publication failed kept its pins"
        );

        // A kept row keeps every pin it took until its sealed release.
        let custody = ledger_custody(LedgerBackend::new(LEDGER_BASE, &[Pin, Pin, Pin]));
        let kept = custody
            .retain(sample_request(9, LEDGER_BASE + 0x10_0000), frame(0x3000))
            .unwrap()
            .expect("a whole row is retained");
        let backend = custody.backend(&TestSeal);
        assert_eq!(
            backend.live(),
            vec![0x51, 0x52, 0x53],
            "a kept row lost a pin"
        );
        kept.release(&TestSeal, &mut LedgerVenue(backend));
        assert_eq!(backend.live(), Vec::<u64>::new());
    }

    #[test]
    fn structural_copy_of_child_identity_page_closes_parent_shim_and_preserves_parent() {
        use carrick_mem::memory::{
            IDENTITY_OFF_CLOCK_GATE, IDENTITY_OFF_PID, IDENTITY_OFF_SHIM_ENABLED,
            IDENTITY_OFF_SHIM_SYSCALLS, LINUX_IDENTITY_PAGE_BASE, LINUX_KERNEL_REGION_BASE,
        };

        let identity_offset = LINUX_IDENTITY_PAGE_BASE - LINUX_KERNEL_REGION_BASE;
        let parent_control_ipa = 0x0000_0004_1000_0000;
        let child_control_ipa = 0x0000_0004_2000_0000;
        let src_identity_ipa = parent_control_ipa + identity_offset;
        let dst_identity_ipa = child_control_ipa + identity_offset;
        let src_other_ipa = parent_control_ipa + 0x1000;
        let dst_other_ipa = child_control_ipa + 0x1000;

        let src_identity = VecArena::new(src_identity_ipa, 0x00, 0x1000);
        let dst_identity = VecArena::new(dst_identity_ipa, 0xee, 0x1000);
        let src_other = VecArena::new(src_other_ipa, 0x5c, 0x1000);
        let dst_other = VecArena::new(dst_other_ipa, 0x00, 0x1000);

        let parent_pid: u32 = 0x1234_5678;
        let parent_syscalls: u64 = 0x8000_0000_0000_0042;
        {
            let mut bytes = src_identity.bytes.lock();
            bytes[IDENTITY_OFF_PID as usize..IDENTITY_OFF_PID as usize + 4]
                .copy_from_slice(&parent_pid.to_le_bytes());
            bytes[IDENTITY_OFF_SHIM_ENABLED as usize..IDENTITY_OFF_SHIM_ENABLED as usize + 4]
                .copy_from_slice(&1_u32.to_le_bytes());
            bytes[IDENTITY_OFF_SHIM_SYSCALLS as usize..IDENTITY_OFF_SHIM_SYSCALLS as usize + 8]
                .copy_from_slice(&parent_syscalls.to_le_bytes());
            bytes[IDENTITY_OFF_CLOCK_GATE as usize..IDENTITY_OFF_CLOCK_GATE as usize + 4]
                .copy_from_slice(&1_u32.to_le_bytes());
            bytes[0x100] = 0xa5;
        }

        let backend = TestBackend {
            carrier: NonZeroU64::new(9).unwrap(),
            extents: vec![
                (101, Arc::clone(&src_identity), None),
                (202, Arc::clone(&dst_identity), None),
                (303, Arc::clone(&src_other), None),
                (404, Arc::clone(&dst_other), None),
            ],
            native_upgrades: AtomicUsize::new(0),
            published_exec: AtomicBool::new(false),
        };
        let custody = ForkPhysicalCustody::<TestBrand, TestBackend>::new(
            &TestSeal,
            backend,
            Arc::new(|_, _| None),
        );
        let req = sample_request(9, child_control_ipa);

        let _id_pin = custody
            .retain(
                req,
                PortalForkCustody::StructuralCopy {
                    source_ipa: src_identity_ipa,
                    destination_ipa: dst_identity_ipa,
                    len: 0x1000,
                    executable: false,
                },
            )
            .unwrap()
            .expect("child identity page structural copy retained");

        let read_u32 = |buf: &[u8], off: u64| -> u32 {
            let off = off as usize;
            u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
        };
        let read_u64 = |buf: &[u8], off: u64| -> u64 {
            let off = off as usize;
            u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
        };

        let child = dst_identity.bytes.lock();
        assert_eq!(
            read_u32(&child, IDENTITY_OFF_PID),
            0,
            "child identity page must not inherit parent PID"
        );
        assert_eq!(
            read_u32(&child, IDENTITY_OFF_SHIM_ENABLED),
            0,
            "child identity page must close parent's getpid EL1 shim gate"
        );
        assert_eq!(
            read_u64(&child, IDENTITY_OFF_SHIM_SYSCALLS),
            0,
            "child identity page must not inherit parent's EL1 shim syscall counter"
        );
        assert_eq!(
            read_u32(&child, IDENTITY_OFF_CLOCK_GATE),
            0,
            "child identity page must close parent's EL1 clock fast-path gate"
        );
        assert_eq!(
            child[0x100], 0xa5,
            "non-header bytes of the copied control page remain intact"
        );
        drop(child);

        let parent = src_identity.bytes.lock();
        assert_eq!(read_u32(&parent, IDENTITY_OFF_PID), parent_pid);
        assert_eq!(read_u32(&parent, IDENTITY_OFF_SHIM_ENABLED), 1);
        assert_eq!(
            read_u64(&parent, IDENTITY_OFF_SHIM_SYSCALLS),
            parent_syscalls
        );
        assert_eq!(read_u32(&parent, IDENTITY_OFF_CLOCK_GATE), 1);
        drop(parent);

        // Non-identity control copies are never cleared.
        let _other_pin = custody
            .retain(
                req,
                PortalForkCustody::StructuralCopy {
                    source_ipa: src_other_ipa,
                    destination_ipa: dst_other_ipa,
                    len: 0x1000,
                    executable: false,
                },
            )
            .unwrap()
            .expect("non-identity structural copy retained");
        assert!(
            dst_other.bytes.lock()[..0x20].iter().all(|&b| b == 0x5c),
            "non-identity control copy must remain verbatim"
        );
    }
}
