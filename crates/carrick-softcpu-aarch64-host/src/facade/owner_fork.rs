//! The soft carrier's parent-frame pin (#4102 L6a-2 PR 2, part 2b).
//!
//! A fork's custody pins the parent frames its child inherits, so their host
//! bytes outlive any unmap the parent makes before the child's custody ends.
//! Soft's memory owner is its `CarrierCore`, which pins frame extents: every
//! installed window carries exactly one extent over its whole range
//! (`SoftStage2::install_window`), so a pin is a pin on one window.
//!
//! **Where a pin's release runs.** Authority follows the execution lane: the
//! neutral custody that holds a pin
//! ([`carrick_aarch64::owner_fork::NativeChildPhysical`]) decides when it
//! ends, and its sealed `release` hands each pin to the carrier venue its
//! caller already holds: the stage-2 borrow the retiring fork crossing runs
//! under. A [`SoftFramePin`] therefore has no `Drop` release. It is a linear
//! lease: minted only by [`SoftStage2::pin_frame`], ended only by
//! [`SoftStage2::release_frame_pin`], which consumes it. One that is never
//! released keeps its extent pinned, and the carrier core reports the leak as
//! a broken invariant when the carrier drops.
//!
//! **A pin isolates the span it names (#4128).** Soft backs a guest mapping
//! as one alias window, often many pages long, and every soft stage-2 cut is
//! page-aligned. Before it pins, [`SoftStage2::pin_frame`] splits the
//! covering window in place at the page bounds of the pinned span, moving
//! and dropping no byte, so the pin covers exactly one whole window. The
//! neutral custody retains a `Frame` row one page at a time
//! (`retain_extent(cursor, 1)`), so every frame pin is one page: a later
//! cut covers it whole (deferred, below) or misses it, and a parent's
//! partial `munmap` of a mapping its child inherited succeeds, as on Linux.
//! Only a span one pin names whole (a structural copy's) can be more than a
//! page, and only a cut through such a span is refused.
//!
//! **A pinned window's unmap is deferred, as a typed state.** Retiring a
//! pinned window ([`WindowRetirement::Deferred`](super::WindowRetirement))
//! leaves its extent `Retiring` in the core: the window stays reserved (no
//! GPA reuse) and keeps its bytes, but the stage 2 no longer reaches it. The
//! last pin's release finds the extent `Released` and finishes the unmap.
//!
//! | From | Event | To | Owner |
//! |---|---|---|---|
//! | Live, 0 pins, wider than the pinned span | `retain_extent` | split in place: the span is a window of its own, its neighbours keep their bytes; then Live, 1 pin | [`SoftStage2::pin_frame`] → `isolate_span`, then `CarrierCore::pin` |
//! | Live, 0 pins, exactly the span | `retain_extent` | Live, 1 pin | [`SoftStage2::pin_frame`] → `CarrierCore::pin` |
//! | Live, n pins | `retain_extent` inside it | Live, n + 1 pins | [`SoftStage2::pin_frame`] → `CarrierCore::pin` |
//! | Live, 0 pins | unmap or retire of the window | Gone | `retire_window`: `retire_extent` = `Released`, then the core unmap |
//! | Live, n pins | unmap or retire of the whole window | Retiring | `retire_window`: `retire_extent` = `Deferred` |
//! | Live, n pins, more than one page | a cut of part of the window | Live, n pins (refused) | `unmap_stage2_range` |
//! | Retiring, 1 pin | the neutral custody's release | Gone | [`SoftStage2::release_frame_pin`]: `unpin` = `Released`, then the core unmap |
//! | Live, n pins, k of them shared inheritances | unmap or retire of the whole window | Live, owner retired, reachable | `retire_window` = `Inherited` (#4182) |
//! | Live, owner retired, last shared inheritance | the neutral custody's release | Gone, or Retiring under its private pins | [`SoftStage2::release_frame_pin`] → `end_shared_inheritance` → `retire_window` |
//!
//! **A shared row is a mapping, not a copy source (#4182).** A `MAP_SHARED`
//! row's child keeps naming the parent's IPA in its own stage 1, so its pin
//! ([`PinUse::SharedInheritance`]) keeps the window live and reachable after
//! the parent unmaps it. The window retires when its owner has retired it
//! and the last shared inheritor's pin is released.

use core::cell::RefCell;
use core::num::NonZeroU64;
use std::ptr::NonNull;

use carrick_aarch64::owner_fork::{
    NativeChildPhysical, OwnerForkBrand, OwnerForkMappingView, OwnerForkPhysicalBackend,
    OwnerForkPinRelease, OwnerForkRecordSnapshot, RetainedOwnerForkExtent,
};
use carrick_core::mm::own::{CarrierId, GpaExtent, Pin, PinRefusal, Refused};
use carrick_core::mm::retirement::CarrierStage2RecordId;
use carrick_guest_arch::{FrameGpa, KernelVa};
use carrick_hal::TrapError;
use carrick_hal::fork_stock::frame_venue::ForkFrameVenue;
use carrick_hal::fork_stock::{ForkCustodySink, RetiredCustody};
use carrick_mmu_core::aarch64::PageTableError;

use super::{
    BackingSlice, GUEST_PAGE_BYTES, HostAccess, SoftGuestMemory, SoftStage2, SplitBacking,
    Stage2Window, WindowBacking, WindowRetirement, WindowTemplate, soft_carrier_broken,
};

/// The soft carrier's owner-fork brand. Its seal is private to this crate,
/// so no other crate mints, reads or releases soft fork custody.
pub(crate) enum SoftOwnerForkBrand {}

/// The soft carrier's owner-fork seal: crate-private and not `Default`.
pub(crate) struct SoftOwnerForkSeal {
    _private: (),
}

// SAFETY: `SoftOwnerForkSeal` is crate-private and not `Default` (asserted
// below); only `SOFT_OWNER_FORK_SEAL` mints it.
unsafe impl OwnerForkBrand for SoftOwnerForkBrand {
    type Seal = SoftOwnerForkSeal;
}

pub(crate) const SOFT_OWNER_FORK_SEAL: SoftOwnerForkSeal = SoftOwnerForkSeal { _private: () };

const _: () = {
    trait AssertNotDefault {
        const NOT_DEFAULT: () = ();
    }
    impl<T: ?Sized> AssertNotDefault for T {}
    struct Check<T: ?Sized>(core::marker::PhantomData<T>);
    #[allow(dead_code)]
    impl<T: Default> Check<T> {
        const NOT_DEFAULT: usize = 0;
    }
    let (): () = Check::<SoftOwnerForkSeal>::NOT_DEFAULT;
};

/// A fork's pin on one soft window: a linear lease on the window's frame
/// extent in its carrier's core. Not `Copy` or `Clone`; minted only by
/// [`SoftStage2::pin_frame`] and ended only by
/// [`SoftStage2::release_frame_pin`].
#[must_use = "a soft frame pin is ended only by SoftStage2::release_frame_pin"]
#[derive(Debug)]
pub(crate) struct SoftFramePin {
    pin: Pin,
    /// The whole window the pinned extent covers.
    window: GpaExtent,
    /// What the pin holds the window for: a shared inheritance keeps it
    /// reachable for the child's stage 1 (#4182).
    usage: PinUse,
}

impl SoftFramePin {
    /// The window this pin holds.
    pub(crate) fn window(&self) -> GpaExtent {
        self.window
    }
}

/// A view of one pinned window's host bytes. It is valid while its pin is
/// out: the pin keeps the window installed in the core, and the core keeps
/// the window's backing.
#[derive(Debug)]
pub(crate) struct SoftWindowView {
    host: NonNull<u8>,
}

// SAFETY: the view is a raw base into a window its paired pin keeps mapped;
// every access through it is the custody holder's, under the stage-2 borrow.
unsafe impl Send for SoftWindowView {}
// SAFETY: as above; the view holds no interior state.
unsafe impl Sync for SoftWindowView {}

// SAFETY: `host_base` is the base of the window the paired `SoftFramePin`
// keeps installed (and its backing alive) until the pin is released.
unsafe impl OwnerForkMappingView for SoftWindowView {
    fn host_base(&self) -> *mut u8 {
        self.host.as_ptr()
    }

    /// Soft has no instruction cache to maintain: its code coherence is the
    /// code generation, which `publish_user_executable` bumps.
    fn mark_icache_dirty(&self, _offset: usize, _len: usize) {}
}

/// One backing window supplied to a soft native child (anonymous/COW fault or
/// native exec). Retiring it checks both the exact window and its extent token
/// so a stale owner never touches a recycled window at the same IPA.
#[derive(Debug)]
pub(crate) struct SoftNativeOwner {
    window: GpaExtent,
    extent_token: u64,
}

impl SoftNativeOwner {
    #[allow(dead_code)]
    pub(crate) fn new(window: GpaExtent, extent_token: u64) -> Self {
        Self {
            window,
            extent_token,
        }
    }

    /// Release an unused supplied backing window in `stage2`. Matches both
    /// `window` and `extent_token` so a recycled successor at the same IPA is
    /// never touched. Active pins defer unmap (`RetainUntilMmRetirement`).
    pub(crate) fn release_unused_in(
        &self,
        stage2: &mut SoftStage2,
    ) -> Result<carrick_hal::physical_grants::PhysicalGrantRelease, TrapError> {
        let Some(live) = stage2.core.live_extent_at(self.window.ipa()) else {
            return Ok(carrick_hal::physical_grants::PhysicalGrantRelease::Released);
        };
        if live.extent != self.window || live.id.token() != self.extent_token {
            return Ok(carrick_hal::physical_grants::PhysicalGrantRelease::Released);
        }
        match stage2.retire_window(self.window)? {
            super::WindowRetirement::Unmapped { .. } => {
                Ok(carrick_hal::physical_grants::PhysicalGrantRelease::Released)
            }
            super::WindowRetirement::Deferred | super::WindowRetirement::Inherited => {
                Ok(carrick_hal::physical_grants::PhysicalGrantRelease::RetainUntilMmRetirement)
            }
        }
    }
}

/// What a fork pin holds its window for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PinUse {
    /// The bytes, for a private row's copy or a structural copy: a retired
    /// window may become unreachable while the pin keeps its bytes.
    ReadWrite,
    /// A `MAP_SHARED` row's mapping (#4182): the child's stage 1 names the
    /// window's IPA, so it stays reachable until this pin is released.
    SharedInheritance,
}

impl SoftStage2 {
    pub(crate) fn pin_frame(
        &mut self,
        ipa: u64,
        len: u64,
    ) -> Result<Option<RetainedOwnerForkExtent<SoftFramePin, SoftWindowView>>, TrapError> {
        self.pin_window(ipa, len, PinUse::ReadWrite)
    }

    /// Pin `[ipa, ipa + len)` for a fork's custody, with a view of its bytes
    /// and its record. The page-aligned span holding the range is isolated
    /// first: a live, unpinned window wider than the span is split in place
    /// at the span's page bounds (`isolate_span`), so the pin covers exactly
    /// one whole window and no later page-aligned cut can split it (#4128).
    /// A window some pin already holds is pinned again whole.
    ///
    /// Only shared inheritance may pin a protection-limited file mapping.
    /// A pin cannot prolong external storage, even for a shared row.
    fn pin_window(
        &mut self,
        ipa: u64,
        len: u64,
        usage: PinUse,
    ) -> Result<Option<RetainedOwnerForkExtent<SoftFramePin, SoftWindowView>>, TrapError> {
        let Some(span) = page_span(ipa, len) else {
            return Ok(None);
        };
        let span_len = usize::try_from(span.len().get())
            .map_err(|_| TrapError::Hypervisor("soft pin span exceeds usize".into()))?;
        let Some(mut window) = self.window_for_range(span.ipa(), span_len) else {
            return Ok(None);
        };
        match (window.access, usage) {
            (HostAccess::ReadWrite, _)
            | (HostAccess::SharedFilePinOnly, PinUse::SharedInheritance) => {}
            _ => return Ok(None),
        }
        if (window.start, window.end) != (span.ipa(), span.end()) && self.window_pins(window) == 0 {
            self.isolate_span(window, span)?;
            window = self
                .window_for_range(span.ipa(), span_len)
                .filter(|isolated| (isolated.start, isolated.end) == (span.ipa(), span.end()))
                .unwrap_or_else(|| {
                    soft_carrier_broken(format_args!(
                        "soft pin span {:#x}..{:#x} lost its isolated window",
                        span.ipa(),
                        span.end()
                    ))
                });
        }
        let extent = GpaExtent::new(window.start, window.end - window.start)
            .ok_or_else(|| TrapError::Hypervisor("soft window extent overflows".into()))?;
        // Every fallible step comes before the pin is minted, so no error
        // here can drop one (#4120 review P2).
        let record_len = usize::try_from(extent.len().get())
            .map_err(|_| TrapError::Hypervisor("soft window exceeds usize".into()))?;
        let pin = match self.core.pin(ipa, len) {
            Ok(pin) => pin,
            Err(PinRefusal::EmptyRange | PinRefusal::NoLiveExtent | PinRefusal::Overruns(_)) => {
                return Ok(None);
            }
            Err(PinRefusal::Exhausted(id)) => {
                return Err(TrapError::Hypervisor(format!(
                    "soft window extent {id:?} pin count exhausted"
                )));
            }
        };
        if usage == PinUse::SharedInheritance {
            self.begin_shared_inheritance(extent);
        }
        let record = OwnerForkRecordSnapshot {
            record_id: CarrierStage2RecordId(pin.extent().token()),
            ipa: extent.ipa(),
            len: record_len,
            host_addr: window.host.as_ptr() as usize,
            perms: carrick_aarch64::stage2::stage2_perms_bits(window.default_perms),
            logical_owner_generation: None,
        };
        Ok(Some(RetainedOwnerForkExtent {
            pin: SoftFramePin {
                pin,
                window: extent,
                usage,
            },
            mapping: SoftWindowView { host: window.host },
            record,
        }))
    }

    /// Count one more fork child mapping `extent` shared (#4182).
    fn begin_shared_inheritance(&mut self, extent: GpaExtent) {
        use std::collections::btree_map::Entry;
        match self.shared_inheritors.entry(extent.ipa()) {
            Entry::Vacant(vacant) => {
                vacant.insert(super::SharedInheritors {
                    extent,
                    count: NonZeroU64::MIN,
                    owner_retired: false,
                });
            }
            Entry::Occupied(mut occupied) => {
                let inheritors = occupied.get_mut();
                if inheritors.extent != extent {
                    soft_carrier_broken(format_args!(
                        "soft shared inheritance of {:#x}..{:#x} met another window {:#x}..{:#x}",
                        extent.ipa(),
                        extent.end(),
                        inheritors.extent.ipa(),
                        inheritors.extent.end()
                    ));
                }
                // The core's own pin count, which admitted this pin, bounds it.
                inheritors.count = inheritors.count.saturating_add(1);
            }
        }
    }

    /// One fork child stopped mapping `window` shared. When the last goes
    /// and the window's owner has already retired it, the window retires
    /// now: unmapped at once, or deferred to its last private pin.
    fn end_shared_inheritance(&mut self, window: GpaExtent) {
        let Some(inheritors) = self
            .shared_inheritors
            .get_mut(&window.ipa())
            .filter(|inheritors| inheritors.extent == window)
        else {
            soft_carrier_broken(format_args!(
                "soft shared inheritance release of {:#x}..{:#x} has no record",
                window.ipa(),
                window.end()
            ));
        };
        if let Some(count) = NonZeroU64::new(inheritors.count.get() - 1) {
            inheritors.count = count;
            return;
        }
        let owner_retired = inheritors.owner_retired;
        self.shared_inheritors.remove(&window.ipa());
        if !owner_retired {
            return;
        }
        let prev_dyn = self.host_shared.dynamic_publication_count();
        self.host_shared
            .unregister_range(window.ipa(), window.len().get());
        let cur_dyn = self.host_shared.dynamic_publication_count();
        self.bump_tlb_generation_by(prev_dyn.saturating_sub(cur_dyn).saturating_add(1));
        match self.retire_window(window) {
            Ok(WindowRetirement::Unmapped { host, .. }) => drop(host),
            Ok(WindowRetirement::Deferred) => {}
            Ok(WindowRetirement::Inherited) => soft_carrier_broken(format_args!(
                "soft window {:#x}..{:#x} kept an inheritor after its last release",
                window.ipa(),
                window.end()
            )),
            Err(error) => soft_carrier_broken(format_args!(
                "orphaned shared soft window at {:#x} refused its retirement: {error:?}",
                window.ipa()
            )),
        }
    }

    /// Pins outstanding on `window`'s frame extent.
    fn window_pins(&self, window: Stage2Window) -> u64 {
        self.core
            .live_extent_at(window.start)
            .filter(|live| (live.extent.ipa(), live.extent.end()) == (window.start, window.end))
            .map_or(0, |live| live.pins)
    }

    /// Split the live, unpinned window `window` in place so that `span`, a
    /// page-aligned range inside it, is a window of its own (#4128). The
    /// window's extent retires (`Released`: nothing pins it), its code
    /// record goes, and its backing splits at the span's bounds with no
    /// byte moved, dropped or copied; a host page a bound straddles is
    /// shared between both sides (`WindowBacking::split_at`). Up to three
    /// windows are installed back over the same range, each with the
    /// window's permissions, sharing and host access and its own frame
    /// extent. Per-frame permissions are keyed by frame and stay.
    fn isolate_span(&mut self, window: Stage2Window, span: GpaExtent) -> Result<(), TrapError> {
        debug_assert!(window.start <= span.ipa() && span.end() <= window.end);
        let whole = Self::checked_window_extent(window.start, window.end)?;
        let host_granule = usize::try_from(self.geometry.host_backing_granule)
            .map_err(|_| TrapError::Hypervisor("host granule exceeds usize".to_owned()))?;
        self.retire_code_record(whole.ipa())?;
        let WindowRetirement::Unmapped { host_ptr, host } = self.retire_window(whole)? else {
            soft_carrier_broken(format_args!(
                "unpinned soft window {:#x}..{:#x} deferred its isolation",
                whole.ipa(),
                whole.end()
            ));
        };
        let template = WindowTemplate::of(&host);
        let mut rest = BackingSlice {
            host_ptr,
            backing: host._backing,
        };
        let mut rest_start = whole.ipa();
        let mut rest_template = template;
        for cut in [span.ipa(), span.end()] {
            if cut <= rest_start || cut >= whole.end() {
                continue;
            }
            let guest_len = usize::try_from(whole.end() - rest_start)
                .map_err(|_| TrapError::Hypervisor("soft window exceeds usize".into()))?;
            let at = usize::try_from(cut - rest_start)
                .map_err(|_| TrapError::Hypervisor("soft window exceeds usize".into()))?;
            let (left, right) = rest
                .backing
                .split_at(rest.host_ptr, guest_len, at, host_granule);
            self.reinstall_survivor(
                Self::checked_window_extent(rest_start, cut)?,
                left,
                rest_template,
            );
            rest_template = rest_template.advance_shared(at as u64);
            rest = right;
            rest_start = cut;
        }
        self.reinstall_survivor(
            Self::checked_window_extent(rest_start, whole.end())?,
            rest,
            rest_template,
        );
        Ok(())
    }
    /// End one fork pin. The last pin of a window whose retirement it
    /// deferred finishes that window's unmap, and the window's backing drops
    /// here. A pin this carrier's core did not mint is refused and handed
    /// back, with nothing changed.
    pub(crate) fn release_frame_pin(
        &mut self,
        pin: SoftFramePin,
    ) -> Result<(), Refused<SoftFramePin>> {
        let SoftFramePin { pin, window, usage } = pin;
        let released = match self.core.unpin(pin) {
            Ok(released) => released,
            Err(refused) => {
                return Err(Refused {
                    offered: SoftFramePin {
                        pin: refused.offered,
                        window,
                        usage,
                    },
                    reason: refused.reason,
                });
            }
        };
        if usage == PinUse::SharedInheritance {
            self.end_shared_inheritance(window);
        }
        let Some(released) = released else {
            return Ok(());
        };
        let mapping = self
            .core
            .installed_at_or_below(released.extent.ipa())
            .filter(|view| view.extent == released.extent)
            .map(|view| view.id)
            .unwrap_or_else(|| {
                soft_carrier_broken(format_args!(
                    "released soft window extent at {:#x} lost its window",
                    released.extent.ipa()
                ))
            });
        match self.unmap_mapping(mapping, released.extent) {
            Ok(host) => drop(host),
            Err(error) => soft_carrier_broken(format_args!(
                "released soft window at {:#x} refused its deferred unmap: {error:?}",
                released.extent.ipa()
            )),
        }
        Ok(())
    }

    /// Publish `[output, output + len)` for user instruction execution:
    /// every covered frame's code generation moves on, so no block
    /// translated from its old bytes runs again.
    pub(crate) fn publish_user_executable(
        &mut self,
        output: u64,
        len: u64,
    ) -> Result<(), PageTableError> {
        let size = usize::try_from(len).map_err(|_| PageTableError::BadAddress)?;
        if self.host_ptr(output, size).is_none() {
            return Err(PageTableError::UnresolvedArena(output));
        }
        let end = output.checked_add(len).ok_or(PageTableError::BadAddress)?;
        let first = output & !(super::GUEST_PAGE_BYTES - 1);
        let last = end.saturating_sub(1) & !(super::GUEST_PAGE_BYTES - 1);
        let mut frame = first;
        while frame <= last {
            let _ = self.invalidate_code_frame(carrick_guest_arch::FrameGpa::new(frame));
            frame += super::GUEST_PAGE_BYTES;
        }
        Ok(())
    }
}

/// The page-aligned span holding `[ipa, ipa + len)`; `None` for an empty or
/// overflowing range.
fn page_span(ipa: u64, len: u64) -> Option<GpaExtent> {
    let end = ipa.checked_add(len).filter(|_| len != 0)?;
    let first = ipa & !(GUEST_PAGE_BYTES - 1);
    let last = end.checked_add(GUEST_PAGE_BYTES - 1)? & !(GUEST_PAGE_BYTES - 1);
    GpaExtent::new(first, last - first)
}

impl WindowBacking {
    /// Split this backing at guest byte `at`, strictly inside
    /// `[0, guest_len)`, keeping both sides: the empty cut of
    /// [`WindowBacking::split_and_drop`], so cutting and isolating share one
    /// split. No byte moves, drops or is copied; a host page `at` straddles
    /// is one `Shared` segment both sides hold.
    fn split_at(
        self,
        host_ptr: NonNull<u8>,
        guest_len: usize,
        at: usize,
        host_granule: usize,
    ) -> (BackingSlice, BackingSlice) {
        match self.split_and_drop(host_ptr, guest_len, at, at, host_granule) {
            SplitBacking {
                left: Some(left),
                right: Some(right),
            } => (left, right),
            _ => soft_carrier_broken(format_args!(
                "soft window split at {at:#x} of {guest_len:#x} lost a side"
            )),
        }
    }
}

/// One soft fork child's physical custody: the parent frames its fork
/// pinned, each a [`SoftFramePin`] beside a view of its window. The soft
/// stock holds one per child MM (#4102 L6a-2 PR 3), and only the soft sink
/// ends one.
pub(crate) type SoftChildPhysical =
    NativeChildPhysical<SoftOwnerForkBrand, SoftFramePin, SoftWindowView, SoftNativeOwner>;

/// The stage 2 one soft fork crossing (or the carrier's teardown) borrows,
/// shared by the neutral steps it serves: their frame-venue reads
/// ([`ForkFrameVenue`]), the parent pins a reserve retains, and the custody
/// releases the neutral stock decides
/// (`carrick_hal::fork_stock::ForkCustodySink`). Each use borrows the stage
/// 2 for its own call only: a neutral step reads its venue, retains and
/// releases one after another, never nested. A soft custody holds linear
/// pins, so it never names `DropReleases`: this is its only sink, and every
/// pin it ends goes back to the core under this borrow, through the sealed
/// [`NativeChildPhysical::release`].
pub(crate) struct SoftCrossingStage2<'s> {
    stage2: RefCell<&'s mut SoftStage2>,
}

impl<'s> SoftCrossingStage2<'s> {
    pub(crate) fn new(stage2: &'s mut SoftStage2) -> Self {
        Self {
            stage2: RefCell::new(stage2),
        }
    }

    /// The borrowed stage 2, for one mechanics step of the crossing.
    pub(crate) fn stage2(&self) -> core::cell::RefMut<'_, &'s mut SoftStage2> {
        self.stage2.borrow_mut()
    }
}

// SAFETY: every answer is the borrowed `SoftStage2`'s own (its
// `ForkFrameVenue` contract), read under a borrow of this crossing's stage 2.
unsafe impl ForkFrameVenue for SoftCrossingStage2<'_> {
    fn frame_host(&self, frame: FrameGpa, len: usize) -> Option<NonNull<u8>> {
        self.stage2.borrow().frame_host(frame, len)
    }

    fn retained_metadata(
        &self,
        address: KernelVa,
        len: usize,
    ) -> Option<(NonNull<u8>, u64, usize)> {
        self.stage2.borrow().retained_metadata(address, len)
    }
}

impl ForkCustodySink<SoftChildPhysical> for &SoftCrossingStage2<'_> {
    /// The stage 2's own carrier: the identity its stock was made for
    /// (`SoftForkStock::new`) and its owner-fork backend transfers under.
    fn carrier(&self) -> NonZeroU64 {
        self.stage2.borrow().core.carrier().raw()
    }

    fn release(&mut self, retired: RetiredCustody<SoftChildPhysical>) {
        let mut stage2 = self.stage2.borrow_mut();
        retired.into_custody().release_with_backings(
            &SOFT_OWNER_FORK_SEAL,
            &mut **stage2,
            |stage2, backing| {
                if let Err(error) = backing.release_unused_in(stage2) {
                    soft_carrier_broken(format_args!(
                        "soft fork custody failed to release supplied window {:?}: {error:?}",
                        backing.window
                    ));
                }
            },
        );
    }
}
/// The neutral custody hands each pin it ends to the stage 2 its caller
/// holds. A pin the core refuses here was not this carrier's, which no
/// custody under the soft seal can hold: a broken invariant.
impl OwnerForkPinRelease<SoftFramePin> for SoftStage2 {
    fn release_pin(&mut self, pin: SoftFramePin) {
        if let Err(refused) = self.release_frame_pin(pin) {
            soft_carrier_broken(format_args!(
                "soft fork custody held a foreign pin on {:?}: {:?}",
                refused.offered.window(),
                refused.reason
            ));
        }
    }
}

/// The soft carrier's owner-fork backend for one crossing: it shares the
/// stage 2 the crossing borrows, so every pin is taken under that borrow.
pub(crate) struct SoftOwnerForkBackend<'c, 's> {
    stage2: &'c SoftCrossingStage2<'s>,
    carrier: CarrierId,
}

impl<'c, 's> SoftOwnerForkBackend<'c, 's> {
    pub(crate) fn new(stage2: &'c SoftCrossingStage2<'s>) -> Self {
        let carrier = stage2.stage2.borrow().core.carrier();
        Self { stage2, carrier }
    }
}

/// A retention the row funnel hands back before its custody was admitted
/// returns its pins through the backend that minted them, under the
/// crossing's borrow of the stage 2.
impl OwnerForkPinRelease<SoftFramePin> for &SoftOwnerForkBackend<'_, '_> {
    fn release_pin(&mut self, pin: SoftFramePin) {
        OwnerForkPhysicalBackend::release_pin(*self, pin);
    }
}

// SAFETY: `retain_extent` answers only `SoftStage2::pin_frame`'s result: a
// pin on the one live window holding the range, whose view is that window's
// host base (`record.host_addr == mapping.host_base()`) and whose record is
// the whole window. The pin keeps the window installed and its backing alive
// until it is released. Distinct record ids are distinct extents, and
// windows never overlap in GPA or host bytes. Shared inheritance uses the
// same pin and record without requiring host access to the file bytes.
unsafe impl OwnerForkPhysicalBackend for SoftOwnerForkBackend<'_, '_> {
    type Pin = SoftFramePin;
    type Mapping = SoftWindowView;
    type NativeOwner = SoftNativeOwner;

    fn transfer_carrier(&self) -> NonZeroU64 {
        self.carrier.raw()
    }

    fn retain_extent(
        &self,
        ipa: u64,
        len: u64,
    ) -> Result<Option<RetainedOwnerForkExtent<SoftFramePin, SoftWindowView>>, TrapError> {
        self.stage2.stage2().pin_frame(ipa, len)
    }

    fn retain_shared_frame(
        &self,
        ipa: u64,
    ) -> Result<Option<RetainedOwnerForkExtent<SoftFramePin, SoftWindowView>>, TrapError> {
        self.stage2
            .stage2()
            .pin_window(ipa, 1, PinUse::SharedInheritance)
    }

    fn upgrade_native_owner(&self, _ipa: u64, _generation: u64) -> Option<SoftNativeOwner> {
        None
    }

    /// A pin no retention kept ends here, under the crossing's borrow of
    /// the stage 2 (#4120 review P0).
    fn release_pin(&self, pin: SoftFramePin) {
        OwnerForkPinRelease::release_pin(&mut **self.stage2.stage2(), pin);
    }

    fn publish_user_executable(&self, ipa: u64, len: u64) -> Result<(), PageTableError> {
        self.stage2.stage2().publish_user_executable(ipa, len)
    }
}

#[cfg(test)]
mod tests;
