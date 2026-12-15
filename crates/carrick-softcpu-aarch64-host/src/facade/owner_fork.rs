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
//! **A pinned window's unmap is deferred, as a typed state.** Retiring a
//! pinned window ([`WindowRetirement::Deferred`](super::WindowRetirement))
//! leaves its extent `Retiring` in the core: the window stays reserved (no
//! GPA reuse) and keeps its bytes, but the stage 2 no longer reaches it. The
//! last pin's release finds the extent `Released` and finishes the unmap.
//!
//! | From | Event | To | Owner |
//! |---|---|---|---|
//! | Live, 0 pins | `retain_extent` | Live, n pins | [`SoftStage2::pin_frame`] → `CarrierCore::pin` |
//! | Live, 0 pins | unmap or retire of the window | Gone | `retire_window`: `retire_extent` = `Released`, then the core unmap |
//! | Live, n pins | unmap or retire of the whole window | Retiring | `retire_window`: `retire_extent` = `Deferred` |
//! | Live, n pins | a cut of part of the window | Live, n pins (refused) | `unmap_stage2_range` |
//! | Retiring, 1 pin | the neutral custody's release | Gone | [`SoftStage2::release_frame_pin`]: `unpin` = `Released`, then the core unmap |

use core::cell::RefCell;
use core::num::NonZeroU64;
use std::ptr::NonNull;

use carrick_aarch64::owner_fork::{
    OwnerForkBrand, OwnerForkMappingView, OwnerForkPhysicalBackend, OwnerForkPinRelease,
    OwnerForkRecordSnapshot, RetainedOwnerForkExtent,
};
use carrick_core::mm::own::{CarrierId, GpaExtent, Pin, PinRefusal, Refused};
use carrick_core::mm::retirement::CarrierStage2RecordId;
use carrick_hal::TrapError;
use carrick_mmu_core::aarch64::PageTableError;

use super::{HostAccess, SoftGuestMemory, SoftStage2, soft_carrier_broken};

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

/// The soft carrier never has a native-frame owner to upgrade: its frames
/// live in its windows.
#[derive(Debug)]
pub(crate) enum SoftNativeOwner {}

impl SoftStage2 {
    /// Pin the live window holding `[ipa, ipa + len)` for a fork's custody,
    /// with a view of its bytes and its record. `None` when no live window
    /// holds the whole range (the owner may select again), or when the
    /// window is not [`HostAccess::ReadWrite`]: external memory (a retained
    /// metadata or IPC window) whose owner frees it on its own retirement,
    /// so a deferred unmap would not keep it, or a shared alias the host
    /// cannot read and write.
    pub(crate) fn pin_frame(
        &mut self,
        ipa: u64,
        len: u64,
    ) -> Result<Option<RetainedOwnerForkExtent<SoftFramePin, SoftWindowView>>, TrapError> {
        let Some(window) = self.window_for_range(ipa, usize::try_from(len).unwrap_or(usize::MAX))
        else {
            return Ok(None);
        };
        if window.access != HostAccess::ReadWrite {
            return Ok(None);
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
            },
            mapping: SoftWindowView { host: window.host },
            record,
        }))
    }

    /// End one fork pin. The last pin of a window whose retirement it
    /// deferred finishes that window's unmap, and the window's backing drops
    /// here. A pin this carrier's core did not mint is refused and handed
    /// back, with nothing changed.
    pub(crate) fn release_frame_pin(
        &mut self,
        pin: SoftFramePin,
    ) -> Result<(), Refused<SoftFramePin>> {
        let SoftFramePin { pin, window } = pin;
        let released = match self.core.unpin(pin) {
            Ok(released) => released,
            Err(refused) => {
                return Err(Refused {
                    offered: SoftFramePin {
                        pin: refused.offered,
                        window,
                    },
                    reason: refused.reason,
                });
            }
        };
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

/// The soft carrier's owner-fork backend for one crossing: it borrows the
/// stage 2 the crossing holds, so every pin is taken under that borrow.
pub(crate) struct SoftOwnerForkBackend<'s> {
    stage2: RefCell<&'s mut SoftStage2>,
    carrier: CarrierId,
}

impl<'s> SoftOwnerForkBackend<'s> {
    pub(crate) fn new(stage2: &'s mut SoftStage2) -> Self {
        let carrier = stage2.core.carrier();
        Self {
            stage2: RefCell::new(stage2),
            carrier,
        }
    }
}

// SAFETY: `retain_extent` answers only `SoftStage2::pin_frame`'s result: a
// pin on the one live window holding the range, whose view is that window's
// host base (`record.host_addr == mapping.host_base()`) and whose record is
// the whole window. The pin keeps the window installed and its backing alive
// until it is released. Distinct record ids are distinct extents, and
// windows never overlap in GPA or host bytes.
unsafe impl OwnerForkPhysicalBackend for SoftOwnerForkBackend<'_> {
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
        self.stage2.borrow_mut().pin_frame(ipa, len)
    }

    fn upgrade_native_owner(&self, _ipa: u64, _generation: u64) -> Option<SoftNativeOwner> {
        None
    }

    /// A pin no retention kept ends here, under the stage-2 borrow this
    /// backend holds for its crossing (#4120 review P0).
    fn release_pin(&self, pin: SoftFramePin) {
        OwnerForkPinRelease::release_pin(&mut **self.stage2.borrow_mut(), pin);
    }

    fn publish_user_executable(&self, ipa: u64, len: u64) -> Result<(), PageTableError> {
        self.stage2.borrow_mut().publish_user_executable(ipa, len)
    }
}

#[cfg(test)]
mod tests;
