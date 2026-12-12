//! A file fault whose host byte source the carrier no longer retains (#3912).
//!
//! A sibling thread can unmap the selected reservation, and its owner can
//! retire the mapping's host source, between ring selection and the carrier's
//! supply step. The carrier then holds a selection naming a source it has
//! already dropped. Whether that is a lost race or a broken invariant is a
//! question about the MM's reservation root, not about any ISA or backend, so
//! every carrier (x86 CPL0 and AArch64 HVF) asks it here.
//!
//! The decision, made under the MM's own root lock:
//! - the selected node is gone, or a newer incarnation replaced it: the
//!   selection raced a sibling unmap. The carrier answers `Supplied` with an
//!   empty reply, and the ring reruns its fault against live descriptors.
//! - another holder has the root: contention is "not now". The carrier
//!   enrols on the MM's `Reservations` release (observed before this probe),
//!   and the ring reruns once that holder settles.
//! - the selected incarnation is still live: its source must still be
//!   retained, so a missing one is a broken carrier invariant (fatal).
use super::*;
use carrick_sched_core::spaces::notification::SpaceReleaseVenue;

/// What a missing host file source means for one selected file fault.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AbsentFileSource {
    /// The selected mapping was unmapped or replaced after selection: rerun
    /// the fault against live descriptors.
    Raced,
    /// Another holder has the MM's reservation root: enrol on its
    /// `Reservations` release and rerun ("not now").
    Busy,
}

/// A missing host file source the carrier cannot explain: fatal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AbsentFileSourceFault {
    /// The selected mapping incarnation is still live in the reservation
    /// root, yet its source was not retained.
    LiveMapping,
    /// The MM's reservation root is not admitted, or refused for a reason
    /// other than contention.
    Root(Refusal),
}

impl core::fmt::Display for AbsentFileSourceFault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::LiveMapping => f.write_str("file fault source identity: live mapping"),
            Self::Root(refusal) => write!(f, "file fault source identity: root {refusal:?}"),
        }
    }
}

/// Decide what a missing host source for `window`'s file fault means, by
/// reading the selected node from the MM's live reservation root. The root is
/// tried once and never waited for: `Busy` is returned instead, so a caller
/// holding the MM editor pause keeps the one lock order `editor -> root`, and
/// a caller holding nothing can never block another holder.
///
/// # Safety
/// As [`ResolvedReservationNodes::refresh`]: `bootstrap` must alias `table`'s
/// live carrier bootstrap metadata arena, all `Geometry::BOOTSTRAP_SIZE` bytes
/// of it, mapped for the duration of this call, and `resolver` must resolve
/// that carrier's dynamic metadata extents.
pub unsafe fn verify_absent_file_source<P, R, Policy, Geometry, C>(
    table: &SharedReservations<Policy, Geometry>,
    release: SpaceReleaseVenue<'_, C>,
    resolver: &R,
    bootstrap: core::ptr::NonNull<u8>,
    window: PortalGrantWindow,
) -> Result<AbsentFileSource, AbsentFileSourceFault>
where
    P: PinnedMetadataExtent,
    R: MetadataExtentResolver<Pin = P>,
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros,
{
    let mm = window.operation.mm;
    let index = release
        .zone
        .spaces
        .find(mm.raw())
        .ok_or(AbsentFileSourceFault::Root(Refusal::Stale))?
        .index();
    if !table.admitted(index, mm) {
        return Err(AbsentFileSourceFault::Root(Refusal::Stale));
    }
    let mut nodes = ResolvedReservationNodes::<P, Policy, Geometry>::default();
    let live = loop {
        // SAFETY: the caller's contract is `refresh`'s.
        unsafe { nodes.refresh(table, resolver, bootstrap) }
            .map_err(AbsentFileSourceFault::Root)?;
        let resolved = nodes.bank_count();
        match RootReleaseVenue::new(table, release)
            .and_then(|venue| venue.lock_resolved(index, mm, &nodes, &NoRootWait))
        {
            Ok(mut root) => break root.node(window.fault_page),
            // The table grew a bank after this view resolved: refresh, lock again.
            Err(Refusal::MetadataRequired) if table.storage_generation() > resolved => {}
            Err(Refusal::Busy) => return Ok(AbsentFileSource::Busy),
            Err(refusal) => return Err(AbsentFileSourceFault::Root(refusal)),
        }
    };
    if live.is_some_and(|(_, incarnation)| incarnation == window.mapping_incarnation) {
        return Err(AbsentFileSourceFault::LiveMapping);
    }
    Ok(AbsentFileSource::Raced)
}
