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
use super::{
    NoRootWait, Refusal, ReservationGeometry, ReservationPolicy, ResolvedReservationNodes,
    RootReleaseVenue, SharedReservations,
};
use carrick_core_abi::{MetadataExtentResolver, PinnedMetadataExtent, PortalGrantWindow};
use carrick_sched_core::refusal::{Attempt, InvariantKind, ReleaseCause, Settled};
use carrick_sched_core::spaces::notification::{SpaceReleaseVenue, SpaceWaitCause};

/// The verdict for a selected file fault whose host source is missing: the
/// selected mapping was unmapped or replaced after ring selection, so the
/// carrier reruns the fault against live descriptors.
#[derive(
    ::core::clone::Clone,
    ::core::marker::Copy,
    ::core::fmt::Debug,
    ::core::cmp::Eq,
    ::core::cmp::PartialEq,
)]
pub struct AbsentFileSourceRaced;

/// The selected mapping incarnation is still live in the reservation root,
/// yet its source was not retained: a broken carrier invariant.
pub const ABSENT_SOURCE_LIVE_MAPPING: InvariantKind = InvariantKind {
    domain: "file fault source identity",
    code: 1,
};
/// The MM's reservation root is unknown, not admitted, or refused for a
/// reason other than contention.
pub const ABSENT_SOURCE_ROOT: InvariantKind = InvariantKind {
    domain: "file fault source identity",
    code: 2,
};

/// Decide what a missing host source for `window`'s file fault means, by
/// reading the selected node from the MM's live reservation root. The root is
/// tried once and never waited for: a held root is the shared contention
/// verdict, `Attempt::Contended` on the MM's `Reservations` release, so a caller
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
) -> Result<AbsentFileSourceRaced, Attempt<core::convert::Infallible>>
where
    P: PinnedMetadataExtent,
    R: MetadataExtentResolver<Pin = P>,
    Policy: ReservationPolicy,
    Geometry: ReservationGeometry,
    C: Copy + Send + Sync + zerocopy::FromZeros,
{
    let invariant = |kind| Attempt::Settled(Settled::Invariant(kind));
    let mm = window.operation.mm;
    let index = release
        .zone
        .spaces
        .find(mm.raw())
        .ok_or(invariant(ABSENT_SOURCE_ROOT))?
        .index();
    if !table.admitted(index, mm) {
        return Err(invariant(ABSENT_SOURCE_ROOT));
    }
    let mut nodes = ResolvedReservationNodes::<P, Policy, Geometry>::default();
    let live = loop {
        // SAFETY: the caller's contract is `refresh`'s.
        unsafe { nodes.refresh(table, resolver, bootstrap) }
            .map_err(|_| invariant(ABSENT_SOURCE_ROOT))?;
        let resolved = nodes.bank_count();
        match RootReleaseVenue::new(table, release)
            .and_then(|venue| venue.lock_resolved(index, mm, &nodes, &NoRootWait))
        {
            Ok(mut root) => break root.node(window.fault_page),
            // The table grew a bank after this view resolved: refresh, lock again.
            Err(Refusal::MetadataRequired) if table.storage_generation() > resolved => {}
            Err(Refusal::Busy) => {
                return Err(Attempt::Contended(ReleaseCause::Space(
                    SpaceWaitCause::Reservations,
                )));
            }
            Err(_) => return Err(invariant(ABSENT_SOURCE_ROOT)),
        }
    };
    if live.is_some_and(|(_, incarnation)| incarnation == window.mapping_incarnation) {
        return Err(invariant(ABSENT_SOURCE_LIVE_MAPPING));
    }
    Ok(AbsentFileSourceRaced)
}
