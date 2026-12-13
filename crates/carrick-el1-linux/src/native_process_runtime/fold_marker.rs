//! Fold markers: the proof a retiring ring member's own lane settles on when
//! a sibling's `fold_host_receipts` removed its registry row first (#4022).
//!
//! One marker names one member by its exact execution identity: the process
//! and the carrier record with its incarnation. A record slot's incarnation
//! only rises, so a reused slot is a different marker: it can neither match
//! nor replace an earlier member's. The registry owns the set.
//!
//! - Created only by a fold's exact removal, and only for a member whose own
//!   lane is still retiring in ring. A host-retired member's lane never
//!   comes back, so it leaves no marker behind.
//! - Consumed once by that member's own lane.
//! - Dropped with its process.

use carrick_core::terminal::RemovedRowLane;
use carrick_sched_core::process::TaskKey;

use super::{NativeRecordKey, Vec};

/// The exact member a fold removed: its process and its carrier record
/// (carrier, record slot, incarnation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RingFoldMarker {
    process: TaskKey,
    record: NativeRecordKey,
}

impl RingFoldMarker {
    pub(super) const fn of(process: TaskKey, record: NativeRecordKey) -> Self {
        Self { process, record }
    }
}

/// A small set: at most one marker per member retiring right now, so a
/// vector keeps a second map shape out of the ring image.
pub(super) struct RingFoldMarkers(Vec<RingFoldMarker>);

impl RingFoldMarkers {
    pub(super) const fn new() -> Self {
        Self(Vec::new())
    }

    /// Record a fold's exact removal for the member's own lane to settle on.
    pub(super) fn record(&mut self, marker: RingFoldMarker, lane: RemovedRowLane) {
        match lane {
            RemovedRowLane::RingRetiring => {
                if !self.0.contains(&marker) {
                    self.0.push(marker);
                }
            }
            RemovedRowLane::HostRetired => {}
        }
    }

    /// The member's own lane takes its marker. Only the exact identity
    /// matches.
    #[must_use]
    pub(super) fn consume(&mut self, marker: RingFoldMarker) -> bool {
        let Some(index) = self.0.iter().position(|held| *held == marker) else {
            return false;
        };
        self.0.swap_remove(index);
        true
    }

    pub(super) fn drop_process(&mut self, carrier: usize, process: TaskKey) {
        self.0
            .retain(|marker| (marker.record.0, marker.process) != (carrier, process));
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[cfg(test)]
    pub(super) fn holds(&self, marker: RingFoldMarker) -> bool {
        self.0.contains(&marker)
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.0.len()
    }
}
