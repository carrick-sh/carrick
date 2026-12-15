//! Where a carrier's fork stock finds host memory (#4102, L6a-2 step 1).
//!
//! The fork-stock owner asks a carrier's memory owner two questions: which
//! host bytes back a complete guest-physical frame (to read a quarantined
//! table, prove it cold, or clear it), and which retained window holds a
//! lifecycle loan (to prove a record cold or clear it). [`ForkFrameVenue`] is
//! that one port. A carrier implements only the lookup; the table hygiene
//! built on it ([`physical_ptr`], [`clear_tables`], [`tables_clean`]) is one
//! implementation for every carrier.

use core::ptr::NonNull;

use carrick_el1_abi::ForkLifecycleLoan;
use carrick_guest_arch::{FrameGpa, RootGpa};

use super::{ForkStockServiceError, LifecycleWindow};

/// Bytes in one stage-1 table frame.
const TABLE_FRAME_BYTES: usize = 4096;

/// A carrier memory owner's answer to the fork stock's host-memory questions.
///
/// # Safety
///
/// A pointer [`Self::frame_host`] returns must be valid for reads and writes
/// of `len` bytes for as long as the carrier retains the mapping that covers
/// the frame, and it must back exactly guest-physical `frame..frame + len`.
/// A window [`Self::lifecycle_window`] returns must satisfy
/// [`LifecycleWindow::new`]'s contract for the same lifetime.
pub unsafe trait ForkFrameVenue {
    /// The host address backing guest-physical `[frame, frame + len)`, when
    /// one retained mapping covers all of it. `None` for a span that is not
    /// wholly inside one retained mapping.
    fn frame_host(&self, frame: FrameGpa, len: usize) -> Option<NonNull<u8>>;

    /// The retained window holding `life`'s lifecycle record, when the loan
    /// is well formed and its record lies in the carrier's retained metadata.
    fn lifecycle_window(&self, life: ForkLifecycleLoan) -> Option<LifecycleWindow>;
}

/// Resolve a complete, aligned physical object of type `T` at `frame`. Never
/// a kernel virtual wire record: `frame` is guest-physical.
pub fn physical_ptr<T>(
    venue: &(impl ForkFrameVenue + ?Sized),
    frame: FrameGpa,
) -> Result<*mut T, ForkStockServiceError> {
    venue
        .frame_host(frame, core::mem::size_of::<T>())
        .map(NonNull::as_ptr)
        .filter(|host| host.addr().is_multiple_of(core::mem::align_of::<T>()))
        .map(<*mut u8>::cast::<T>)
        .ok_or(ForkStockServiceError::MemoryAccessFailed)
}

/// Zero every table frame in `pages`, all or nothing: every complete frame is
/// resolved before any is cleared, so a venue that cannot resolve one frame
/// leaves all of them untouched and answers `false`.
///
/// # Safety
///
/// Every page must be a quarantined table frame of a retired MM: no zone slot
/// has it installed, and no host or guest alias reads it while it is cleared.
/// The fork-stock owner issues such frames only after the neutral MM owner
/// retired the MM and every slot published its absence.
pub unsafe fn clear_tables(venue: &(impl ForkFrameVenue + ?Sized), pages: &[RootGpa]) -> bool {
    let Some(pointers) = pages
        .iter()
        .map(|page| physical_ptr::<[u8; TABLE_FRAME_BYTES]>(venue, page.address()).ok())
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    for pointer in pointers {
        // SAFETY: the venue licensed a complete aligned frame at `pointer`,
        // and the caller guarantees no one else uses a quarantined frame.
        unsafe {
            pointer.write([0; TABLE_FRAME_BYTES]);
        }
    }
    true
}

/// Whether every table frame in `pages` resolves and reads all zero.
pub fn tables_clean(venue: &(impl ForkFrameVenue + ?Sized), pages: &[RootGpa]) -> bool {
    pages.iter().all(|page| {
        physical_ptr::<[u8; TABLE_FRAME_BYTES]>(venue, page.address())
            // SAFETY: the venue licensed a complete aligned frame for reads.
            .is_ok_and(|ptr| unsafe { &*ptr }.iter().all(|byte| *byte == 0))
    })
}

#[cfg(test)]
mod tests;
