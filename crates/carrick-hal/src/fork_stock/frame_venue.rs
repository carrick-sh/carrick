//! Where a carrier's fork stock finds host memory (#4102, L6a-2 step 1).
//!
//! The fork-stock owner asks a carrier's memory owner two questions: which
//! host bytes back a complete guest-physical frame (to read a quarantined
//! table, prove it cold, or clear it), and which retained window holds a
//! lifecycle loan (to prove a record cold or clear it). [`ForkFrameVenue`] is
//! that one port. A carrier implements only the two lookups; the hygiene
//! built on them ([`physical_ptr`], [`clear_tables`], [`tables_clean`],
//! [`lifecycle_window`]) is one implementation for every carrier.

use core::ptr::NonNull;

use carrick_el1_abi::ForkLifecycleLoan;
use carrick_guest_arch::{FrameGpa, KernelVa, RootGpa};

use super::{ForkStockServiceError, LifecycleWindow};

/// Bytes in one stage-1 table frame.
const TABLE_FRAME_BYTES: usize = 4096;

/// A carrier memory owner's answer to the fork stock's host-memory questions.
/// Only lookups: every policy above them (alignment, all-or-nothing clears,
/// loan validation) is the neutral code in this module.
///
/// A venue answers *where* bytes live, never *whether* a caller may touch
/// them: an answer stays valid only while the carrier retains the mapping,
/// and only the mapping's own host access applies. Every function here that
/// reads or writes through an answer is therefore `unsafe`, and its caller
/// vouches for the frame: a table frame or lifecycle record this carrier's
/// fork stock installed read-write, retained for the whole use, and excluded
/// from every other reader and writer.
///
/// # Safety
///
/// A pointer [`Self::frame_host`] returns must be the host address that
/// backs exactly guest-physical `frame..frame + len` in a mapping the carrier
/// retains, never a span past one mapping's end and never for an empty span.
/// A span [`Self::retained_metadata`] returns must be the whole retained
/// metadata mapping whose host bytes back exactly kernel VAs
/// `base..base + len`.
pub unsafe trait ForkFrameVenue {
    /// The host address backing guest-physical `[frame, frame + len)`, when
    /// one retained mapping covers all of it. `None` for a span that is not
    /// wholly inside one retained mapping.
    fn frame_host(&self, frame: FrameGpa, len: usize) -> Option<NonNull<u8>>;

    /// The whole retained metadata mapping that covers kernel
    /// `[address, address + len)` and lies inside the carrier's dynamic
    /// metadata aperture: its host base, kernel VA base and length.
    fn retained_metadata(&self, address: KernelVa, len: usize)
    -> Option<(NonNull<u8>, u64, usize)>;
}

/// The retained window holding `life`'s lifecycle record: only a well-formed
/// loan, and only inside one retained metadata mapping.
///
/// The window carries no lifetime and reads and writes through a raw host
/// base, so safe code cannot obtain one: a window that outlived its mapping
/// would read and write freed memory.
///
/// ```compile_fail,E0133
/// use carrick_el1_abi::ForkLifecycleLoan;
/// use carrick_hal::fork_stock::frame_venue::{ForkFrameVenue, lifecycle_window};
/// fn probe(venue: &impl ForkFrameVenue, life: ForkLifecycleLoan) -> bool {
///     lifecycle_window(venue, life).is_some_and(|window| window.clear(life).is_cleared())
/// }
/// ```
///
/// # Safety
///
/// The mapping that holds `life` must be the lifecycle extent this
/// carrier's fork stock installed read-write, and the caller must keep it
/// retained (not unmapped, retired or dropped with its carrier) for as long
/// as the returned window, or anything prepared from it, is used. The caller
/// must also hold the fork stock's exclusion over `life`'s record while it
/// reads or writes through the window: the record is one this stock owns.
pub unsafe fn lifecycle_window(
    venue: &(impl ForkFrameVenue + ?Sized),
    life: ForkLifecycleLoan,
) -> Option<LifecycleWindow> {
    if ForkLifecycleLoan::new(life.page, life.controls)? != life {
        return None;
    }
    let (host, base, len) = venue.retained_metadata(
        life.page,
        core::mem::size_of::<carrick_el1_abi::ThreadLifecyclePage>(),
    )?;
    // SAFETY: `ForkFrameVenue` names the whole retained mapping, which backs
    // kernel VAs `base..base + len`; the caller vouches that it is the
    // stock's read-write lifecycle extent, retained for the window's use.
    Some(unsafe { LifecycleWindow::new(host, base, len as u64) })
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
/// Every page must be a table frame this carrier's fork stock installed
/// read-write, retained for the whole call, and quarantined: a frame of a
/// retired MM that no zone slot has installed, and that no host or guest
/// alias reads while it is cleared. The fork-stock owner issues such frames
/// only after the neutral MM owner retired the MM and every slot published
/// its absence.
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
///
/// It reads each frame through the venue's raw answer, so safe code cannot
/// call it on arbitrary pages:
///
/// ```compile_fail,E0133
/// use carrick_guest_arch::RootGpa;
/// use carrick_hal::fork_stock::frame_venue::{ForkFrameVenue, tables_clean};
/// fn probe(venue: &impl ForkFrameVenue, page: RootGpa) -> bool {
///     tables_clean(venue, &[page])
/// }
/// ```
///
/// # Safety
///
/// As for [`clear_tables`]: every page must be a table frame this carrier's
/// fork stock installed read-write, retained for the whole call, which no
/// host or guest alias writes while it is read (a quarantined frame of a
/// retired MM, or a loaned frame no published MM has reached).
pub unsafe fn tables_clean(venue: &(impl ForkFrameVenue + ?Sized), pages: &[RootGpa]) -> bool {
    pages.iter().all(|page| {
        physical_ptr::<[u8; TABLE_FRAME_BYTES]>(venue, page.address())
            // SAFETY: the venue named a complete aligned frame, and the
            // caller vouches that it is a retained read-write table frame
            // nothing writes while it is read.
            .is_ok_and(|ptr| unsafe { &*ptr }.iter().all(|byte| *byte == 0))
    })
}

#[cfg(test)]
mod tests;
